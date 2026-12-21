"""Importación de repositorios: GitHub.com y GitLab por su API; Bitbucket, Azure DevOps y Git genérico clonando.

source_type git* de la spec v1 (§2A): git, github, gitlab, bitbucket, azure-devops-git. Todos exigen un alias
de la bóveda verificado con git ls-remote antes de bajar nada (§4)."""
import base64
import json
import os
import re
import signal
import subprocess
import time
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

PROVIDERS = {"github": "github.com", "gitlab": config.GITLAB_HOST, "bitbucket": "bitbucket.org",
             "azure-devops-git": "dev.azure.com", **({"git": config.GIT_HOST} if config.GIT_HOST else {})}
# Sin API de archivo en OMEGA: el commit se resuelve con ls-remote y el código se clona.
SOLO_CLON = {"bitbucket", "azure-devops-git", "git"}
# Usuario de la autenticación Basic que acepta cada servidor con un token de acceso.
USUARIO = {"github": "x-access-token", "bitbucket": "x-token-auth", "azure-devops-git": "pat"}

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
VIGILANCIA_SEGUNDOS = 1.0
# Tope en disco del clon mientras corre. Se mide el tamaño sin comprimir (lo único medible antes de empaquetar) y
# es el mismo que valida_zip aplica al ZIP resultante: un clon que lo supere se rechazaría igual al empaquetar.
# MAX_ZIP (comprimido) no sirve como tope de disco: el árbol de trabajo comprime y rechazaría repositorios válidos.
LIMITE_CLON = data.MAX_UNZIPPED
# Entradas (archivos y carpetas) que se cuentan como máximo por pasada: acota el costo de vigilar y corta los
# repositorios con millones de archivos diminutos. Diez veces los archivos que admite el ZIP.
MAX_ENTRADAS_CLON = data.MAX_ARCHIVOS_ZIP * 10


def _exceso_clon(limite):
    return EntradaInvalida(f"El repositorio supera el máximo de {limite // BLOQUE} MiB sin comprimir que acepta OMEGA. "
                           "Probá con otra rama o cargá un ZIP más liviano.")


def _uso_del_clon(carpeta, limite):
    """(bytes, entradas) de la carpeta sin seguir enlaces. Corta apenas se supera el tope de bytes o de entradas."""
    total = entradas = 0
    pendientes = [carpeta]
    while pendientes:
        try:
            with os.scandir(pendientes.pop()) as it:
                for entrada in it:
                    entradas += 1
                    info = entrada.stat(follow_symlinks=False)
                    # El mayor entre el tamaño y los bloques en disco: cuenta los archivos diminutos y los dispersos.
                    total += max(info.st_size, info.st_blocks * 512)
                    if entrada.is_dir(follow_symlinks=False):
                        pendientes.append(entrada.path)
                    if total > limite or entradas > MAX_ENTRADAS_CLON:
                        return total, entradas
        except OSError:
            continue  # Carpeta que git borra o mueve mientras se mide.
    return total, entradas


def _matar_grupo(proceso):
    try:
        os.killpg(proceso.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proceso.wait()


def _ejecutar_git(command, env, vigilar=None):
    """Corre git en su propio grupo de procesos con tiempo máximo y, si se indica, vigilando el tamaño de «vigilar».

    Si se supera el tiempo o el tope se mata el grupo entero (git y sus hijos, como git-remote-https). La salida
    de git se descarta: puede traer la URL y nunca debe llegar a un mensaje ni a un log."""
    proceso = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, start_new_session=True)
    limite_tiempo = time.monotonic() + CLON_SEGUNDOS
    try:
        while True:
            restante = limite_tiempo - time.monotonic()
            try:
                proceso.wait(timeout=max(0.0, min(VIGILANCIA_SEGUNDOS, restante)))
                break
            except subprocess.TimeoutExpired:
                pass
            if restante <= 0:
                raise subprocess.TimeoutExpired(command, CLON_SEGUNDOS)
            if vigilar is not None:
                usado, entradas = _uso_del_clon(vigilar, LIMITE_CLON)
                if usado > LIMITE_CLON:
                    raise _exceso_clon(LIMITE_CLON)
                if entradas > MAX_ENTRADAS_CLON:
                    raise EntradaInvalida(f"El repositorio con historial supera los {MAX_ENTRADAS_CLON} archivos que acepta OMEGA al clonar.")
    except BaseException:
        _matar_grupo(proceso)
        raise
    if proceso.returncode != 0:
        raise subprocess.CalledProcessError(proceso.returncode, command)


def _git_env(provider, token, home):
    """Entorno de git endurecido: solo https, sin redirecciones ni hooks; el token va por variables de entorno."""
    config = {"http.followRedirects": "false", "core.hooksPath": "/dev/null",
              "protocol.allow": "never", "protocol.https.allow": "always", "advice.detachedHead": "false"}
    if token:
        usuario = USUARIO.get(provider, "oauth2")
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
            r = subprocess.run(["git", "ls-remote", "--heads", "--", _url_clon(provider, project)],
                               env=_git_env(provider, token, tmp), stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, timeout=20, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return "FAIL"
    if r.returncode == 0:
        return "OK"
    return "EXPIRED" if re.search(r"\b(401|403)\b", r.stderr) else "FAIL"


def _url_clon(provider, project):
    # Azure DevOps no acepta el sufijo .git en la ruta org/proyecto/_git/repositorio.
    return "https://" + PROVIDERS[provider] + "/" + project + ("" if provider == "azure-devops-git" else ".git")


def _resolver(provider, project, branch, token):
    """Commit de la rama (o de HEAD) con git ls-remote, para los servidores que se clonan sin API."""
    ref = "refs/heads/" + branch if branch else "HEAD"
    with tempfile.TemporaryDirectory() as tmp:
        try:
            r = subprocess.run(["git", "ls-remote", "--", _url_clon(provider, project), ref],
                               env=_git_env(provider, token, tmp), stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise EntradaInvalida("No se pudo consultar el repositorio con git ls-remote.") from None
    linea = next((l.split("\t") for l in r.stdout.splitlines() if l.endswith("\t" + ref)), None)
    if r.returncode != 0 or not linea or not re.fullmatch("[a-f0-9]{40}", linea[0]):
        raise EntradaInvalida("El servidor Git no confirmó el commit de la rama. Revisá repositorio y rama.")
    return linea[0]


def _clonar(provider, project, branch, revision, token, destino, historia=True):
    """Clona, fija el commit confirmado y empaqueta en un ZIP: árbol y .git con historia, solo el árbol sin ella."""
    url = _url_clon(provider, project)
    with tempfile.TemporaryDirectory(dir=destino.parent) as tmp:
        env = _git_env(provider, token, tmp)
        repo = Path(tmp) / "repo"
        clone = ["git", "clone", "--quiet", "--no-tags", "--single-branch", *([] if historia else ["--depth", "1"]),
                 *(["--branch", branch] if branch else []), "--", url, str(repo)]
        try:
            for command in (clone, ["git", "-C", str(repo), "checkout", "--quiet", "--detach", revision]):
                _ejecutar_git(command, env, vigilar=repo)
        except FileNotFoundError:
            raise EntradaInvalida("Esta instalación de OMEGA no tiene git para clonar con historial.") from None
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            raise EntradaInvalida("No se pudo clonar el repositorio con historial. Revisá repositorio, rama y token.") from None
        archivos = 0
        with zipfile.ZipFile(destino, "x", compression=zipfile.ZIP_DEFLATED) as salida:
            for path in sorted(repo.rglob("*")):
                if path.is_symlink() or not path.is_file():
                    continue  # Los enlaces simbólicos no se aceptan en las entradas de OMEGA.
                if not historia and path.relative_to(repo).parts[0] == ".git":
                    continue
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
        # Azure DevOps copia la URL como https://org@dev.azure.com/...: el usuario se descarta, nunca se usa.
        if (u.scheme != "https" or (u.hostname or "") != PROVIDERS.get(provider) or u.password or u.port
                or u.query or u.fragment):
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
    if (provider not in PROVIDERS or len(parts) < 2 or provider in ("github", "bitbucket") and len(parts) != 2
            or provider == "azure-devops-git" and (len(parts) != 4 or parts[2] != "_git")
            or any(not re.fullmatch(r"[\w.-]{1,120}", p, re.ASCII) or p in (".","..") for p in parts)
            or len(project) > 350 or len(branch) > 160 or any(ord(c) < 32 for c in branch)):
        raise EntradaInvalida("Revisá el proveedor, el proyecto (grupo/repositorio) y la rama.")
    alias, token = credencial_git(provider, project, obj.get("secret_alias"))
    if provider in SOLO_CLON:
        temporal = data.temp_input()
        try:
            revision = _resolver(provider, project, branch, token)
            _clonar(provider, project, branch, revision, token, temporal, historia=history)
            result = source.inspect_file(temporal, "application/zip", desired)
        finally:
            temporal.unlink(missing_ok=True)
        return _registrar(result, provider, project, revision, branch, alias, history)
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
    return _registrar(result, provider, project, revision, branch, alias, history)


def _registrar(result, provider, project, revision, branch, alias, history):
    repository = "https://"+PROVIDERS[provider]+"/"+project
    with data.connect() as con:
        con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)",(result["input_id"],repository,revision,branch))
        # manifest.run.json (§4): solo el alias y el tipo de fuente, nunca la credencial.
        con.execute("INSERT OR REPLACE INTO input_sources VALUES(?,?,?)", (result["input_id"], provider, alias))
    return {**result,"repository":repository,"commit":revision,"history":history,"source_type":provider,"secretAliasUsed":alias}
