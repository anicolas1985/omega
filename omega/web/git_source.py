"""Importación de archivos desde las APIs de GitHub.com y GitLab."""
import base64
import json
import os
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request
from .. import config, data, destinos
from . import source
from ..errores import EntradaInvalida

def build_opener(*manejadores):
    # Cada conexión valida tras resolver el DNS que el destino no sea interno (anti-SSRF).
    return destinos.opener(*manejadores)


class ArchiveRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != "https" or url.netloc != "codeload.github.com" or req.host != "api.github.com":
            raise EntradaInvalida("El proveedor redirigió a un destino no admitido.")
        return Request(newurl, headers={"User-Agent": "OMEGA-v3"})

PROVIDERS = {"github":"github.com", "gitlab":config.GITLAB_HOST}

def provider_for(host):
    return next((key for key, domain in PROVIDERS.items() if host == domain), None)

def allowed_providers():
    with data.connect() as con:
        con.execute("CREATE TABLE IF NOT EXISTS v3_git_policy (id INTEGER PRIMARY KEY, providers TEXT NOT NULL)")
        row = con.execute("SELECT providers FROM v3_git_policy WHERE id=1").fetchone()
    return row[0].split() if row else list(PROVIDERS)

def set_providers(value):
    if not isinstance(value, list) or any(not isinstance(p,str) or p not in PROVIDERS for p in value):
        raise EntradaInvalida("Proveedor inválido")
    allowed_providers()
    with data.connect() as con:
        con.execute("INSERT OR REPLACE INTO v3_git_policy VALUES(1,?)", (" ".join(sorted(set(value))),))
    return {"providers": allowed_providers()}

BLOQUE = 1024 * 1024

def _exceso():
    """Mensaje cuando el repositorio descargado supera el máximo comprimido que acepta OMEGA."""
    return EntradaInvalida(f"El repositorio supera el máximo de {data.MAX_ZIP // BLOQUE} MiB comprimidos que soporta OMEGA. "
                           "Probá con otra rama o cargá un ZIP más liviano.")

def _descargar(response, destino):
    """Escribe la respuesta en disco por bloques y corta al superar el máximo, sin acumularla en memoria."""
    declarado = response.headers.get("Content-Length") if getattr(response, "headers", None) is not None else None
    if isinstance(declarado, str) and declarado.isdigit() and int(declarado) > data.MAX_ZIP:
        raise _exceso()
    total = 0
    with destino.open("xb") as salida:
        while bloque := response.read(BLOQUE):
            total += len(bloque)
            if total > data.MAX_ZIP:
                raise _exceso()
            salida.write(bloque)

CLON_SEGUNDOS = 600


def _git_env(provider, token, home):
    """Entorno de git endurecido: solo https, sin redirecciones ni hooks; el token va por variables de entorno."""
    config = {"http.followRedirects": "false", "core.hooksPath": "/dev/null",
              "protocol.allow": "never", "protocol.https.allow": "always", "advice.detachedHead": "false"}
    if token:
        usuario = "x-access-token" if provider == "github" else "oauth2"
        # Por variables de entorno y no por argumentos: el token no queda visible en la lista de procesos.
        config["http.extraHeader"] = "Authorization: Basic " + base64.b64encode((usuario + ":" + token).encode()).decode()
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "GIT_TERMINAL_PROMPT": "0",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_LFS_SKIP_SMUDGE": "1",
           "GIT_CONFIG_COUNT": str(len(config))}
    for i, (key, value) in enumerate(config.items()):
        env["GIT_CONFIG_KEY_%d" % i], env["GIT_CONFIG_VALUE_%d" % i] = key, value
    return env


def repositorio(url):
    """(proveedor, proyecto) de una URL https de un servidor Git permitido, o EntradaInvalida."""
    partes = urlsplit(url if isinstance(url, str) else "")
    provider = provider_for((partes.hostname or "").lower())
    project = partes.path.strip("/").removesuffix(".git")
    if (partes.scheme != "https" or partes.username or partes.password or partes.port or not provider
            or provider not in allowed_providers() or not re.fullmatch(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+", project)):
        raise EntradaInvalida("Indicá la URL https de un repositorio de un servidor Git permitido")
    return provider, project


def ls_remote(url, token):
    """Prueba en memoria de una credencial git* (bóveda, §3): OK, EXPIRED (401/403) o FAIL. No clona nada."""
    provider, project = repositorio(url)
    with tempfile.TemporaryDirectory() as tmp:
        try:
            r = subprocess.run(["git", "ls-remote", "--heads", "--", "https://" + PROVIDERS[provider] + "/" + project + ".git"],
                               env=_git_env(provider, token, tmp), stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, timeout=20, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return "FAIL"
    if r.returncode == 0:
        return "OK"
    return "EXPIRED" if re.search(r"\b(401|403)\b", r.stderr) else "FAIL"


def _clonar(provider, project, branch, revision, token, destino):
    """Clona con historial completo, fija el commit confirmado por la API y empaqueta árbol y .git en un ZIP."""
    url = "https://" + PROVIDERS[provider] + "/" + project + ".git"
    with tempfile.TemporaryDirectory(dir=destino.parent) as tmp:
        env = _git_env(provider, token, tmp)
        repo = Path(tmp) / "repo"
        clone = ["git", "clone", "--quiet", "--no-tags", "--single-branch", *(["--branch", branch] if branch else []),
                 "--", url, str(repo)]
        try:
            for command in (clone, ["git", "-C", str(repo), "checkout", "--quiet", "--detach", revision]):
                subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=CLON_SEGUNDOS, check=True)
        except FileNotFoundError:
            raise EntradaInvalida("Esta instalación de OMEGA no tiene git para clonar con historial.") from None
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            raise EntradaInvalida("No se pudo clonar el repositorio con historial. Revisá repositorio, rama y token.") from None
        archivos = 0
        with zipfile.ZipFile(destino, "x", compression=zipfile.ZIP_DEFLATED) as salida:
            for path in sorted(repo.rglob("*")):
                if path.is_symlink() or not path.is_file():
                    continue  # Los enlaces simbólicos no se aceptan en las entradas de OMEGA.
                archivos += 1
                if archivos > data.MAX_ARCHIVOS_ZIP:
                    raise EntradaInvalida(f"El repositorio con historial supera los {data.MAX_ARCHIVOS_ZIP} archivos que acepta OMEGA.")
                salida.write(path, path.relative_to(repo).as_posix())
                if destino.stat().st_size > data.MAX_ZIP:
                    raise _exceso()


def normalize_project(provider, project):
    if provider == "gitlab" and PROVIDERS["gitlab"] != "gitlab.com" and "://" not in project:
        raise EntradaInvalida("Usá la URL HTTPS completa de GitLab corporativo.")
    if "://" in project:
        u = urlsplit(project)
        if u.scheme != "https" or u.netloc.lower() != PROVIDERS.get(provider) or u.query or u.fragment:
            raise EntradaInvalida("Pegá la URL HTTPS del repositorio del proveedor elegido.")
        project = u.path
    return project.strip("/").removesuffix(".git")

def credencial_git(provider, project, alias):
    """Alias obligatorio de la bóveda del mismo entorno, verificado con ls-remote ANTES de clonar (§4).

    Falla con EntradaInvalida (precondición, no es una violación del gate OPA) si falta el alias, no existe,
    no es compatible con git*, está vencido o la verificación previa no da OK. Devuelve (alias, token)."""
    from .. import boveda
    if not isinstance(alias, str) or not alias:
        raise EntradaInvalida("Precondición git*: elegí un secreto de la bóveda para esta fuente.")
    try:
        token, meta = boveda.valor(alias, provider)
    except KeyError:
        raise EntradaInvalida(f"Precondición git*: el alias «{alias}» no existe en la bóveda de este entorno.") from None
    except boveda.SinBoveda as exc:
        raise EntradaInvalida("Precondición git*: la bóveda no está disponible (" + str(exc) + ").") from None
    if any(ord(c) < 32 for c in token):
        raise EntradaInvalida(f"Precondición git*: el secreto «{alias}» tiene caracteres de control. Rotalo en Ajustes.")
    if meta["last_test"] == "EXPIRED":
        raise EntradaInvalida(f"Precondición git*: el secreto «{alias}» está vencido. Rotalo en Ajustes.")
    resultado = ls_remote("https://" + PROVIDERS[provider] + "/" + project, token)
    if resultado != meta["last_test"]:
        boveda.marcar(alias, resultado)
    if resultado != "OK":
        raise EntradaInvalida(f"Precondición git*: «{alias}» no pasó la verificación previa ({resultado}). No se clonó nada.")
    return alias, token


def inspect_git(obj, desired=None):
    provider = obj.get("provider")
    project = str(obj.get("project") or "").strip().strip("/")
    branch = str(obj.get("branch") or "").strip()
    history = obj.get("history") is True
    if provider not in allowed_providers():
        raise EntradaInvalida("El proveedor está deshabilitado en Ajustes.")
    if "token" in obj:
        raise EntradaInvalida("Los tokens se cargan en la bóveda de secretos: elegí un alias.")
    project = normalize_project(provider, project)
    parts = project.split("/")
    if (provider not in ("github","gitlab") or len(parts) < 2 or provider == "github" and len(parts) != 2
            or any(not re.fullmatch(r"[\w.-]{1,120}", p, re.ASCII) or p in (".","..") for p in parts)
            or len(project) > 350 or len(branch) > 160 or any(ord(c) < 32 for c in branch)):
        raise EntradaInvalida("Revisá el proveedor, el proyecto (grupo/repositorio) y la rama.")
    alias, token = credencial_git(provider, project, obj.get("secret_alias"))
    headers = {"User-Agent": "OMEGA-v3"}
    if provider == "github":
        base = "https://api.github.com/repos/" + project
        if token:
            headers["Authorization"] = "Bearer " + token
    else:
        base = "https://" + PROVIDERS["gitlab"] + "/api/v4/projects/" + quote(project, safe="") + "/repository"
        if token:
            headers["PRIVATE-TOKEN"] = token
    # El archivo se baja directo a disco (nunca completo en memoria) y se analiza desde ahí.
    temporal = data.temp_input()
    try:
        try:
            opener = build_opener(ArchiveRedirect())
            resolve = base + "/commits/" + quote(branch or "HEAD", safe="")
            with opener.open(Request(resolve,headers=headers),timeout=30) as response:
                commit = json.load(response)
            revision = commit.get("sha" if provider == "github" else "id")
            if not isinstance(revision,str) or not re.fullmatch("[a-f0-9]{40}",revision):
                raise EntradaInvalida("El proveedor no confirmó el commit")
            if history:
                # shortcut: GitLab no informa el tamaño sin permisos extra; el clon solo queda acotado por tiempo.
                if provider == "github":
                    # Tamaño declarado por GitHub (KiB): evita clonar algo que igual se rechazaría.
                    with opener.open(Request(base, headers=headers), timeout=30) as response:
                        size = json.load(response).get("size")
                    if isinstance(size, int) and size * 1024 > data.MAX_ZIP:
                        raise _exceso()
                _clonar(provider, project, branch, revision, token, temporal)
            else:
                url = base + ("/zipball/" if provider == "github" else "/archive.zip?sha=") + revision
                with opener.open(Request(url, headers=headers), timeout=30) as response:
                    _descargar(response, temporal)
        except HTTPError as exc:
            raise EntradaInvalida(f"El proveedor respondió HTTP {exc.code}. Revisá repositorio, rama y token de lectura.") from None
        except (URLError, TimeoutError, OSError) as exc:
            motivo = getattr(exc, "reason", exc)
            if isinstance(motivo, destinos.DestinoProhibido):
                raise EntradaInvalida("Destino del proveedor no permitido: " + str(motivo)) from None
            raise EntradaInvalida("No se pudo descargar el repositorio desde el proveedor.") from None
        result = source.inspect_file(temporal,"application/zip",desired)
    finally:
        temporal.unlink(missing_ok=True)
    repository = "https://"+PROVIDERS[provider]+"/"+project
    with data.connect() as con:
        con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)",(result["input_id"],repository,revision,branch))
        # manifest.run.json (§4): solo el alias y el tipo de fuente, nunca la credencial.
        con.execute("INSERT OR REPLACE INTO input_sources VALUES(?,?,?)", (result["input_id"], provider, alias))
    return {**result,"repository":repository,"commit":revision,"history":history,"source_type":provider,"secretAliasUsed":alias}
