"""Importación de repositorios: GitHub.com y GitLab por su API; Bitbucket, Azure DevOps y Git genérico clonando.

source_type git* de la spec v1 (§2A): git, github, gitlab, bitbucket, azure-devops-git. Todos exigen un alias
de la bóveda verificado con git ls-remote antes de bajar nada (§4)."""
import base64
import json
import os
import re
import signal
import socket
import ssl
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

def _contexto_tls():
    """Contexto TLS del sistema, más OMEGA_CA_BUNDLE si está definida. La verificación nunca se desactiva."""
    contexto = ssl.create_default_context()
    if config.CA_BUNDLE:
        contexto.load_verify_locations(cafile=config.CA_BUNDLE)
    return contexto


def build_opener(*manejadores):
    # Cada conexión valida tras resolver el DNS que el destino no sea interno (anti-SSRF).
    return destinos.opener(*manejadores, context=_contexto_tls())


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

def host_de(partes):
    """host[:puerto] de una URL separada con urlsplit, en minúsculas. ValueError si el puerto es inválido."""
    puerto = partes.port
    return (partes.hostname or "").lower() + (":%d" % puerto if puerto is not None else "")


def provider_for(host):
    """Proveedor cuyo host declarado (con su puerto, si lo tiene) coincide exactamente con `host`."""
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

# Causas de un fallo contra el servidor Git, reconocidas en la salida de git (con LC_ALL=C) o en el código HTTP de
# la API. Del texto de git solo se toma la causa: la salida nunca se devuelve ni se registra (puede traer la URL).
_PATRONES_GIT = (
    ("certificado", r"SSL certificate problem|certificate verif|unable to get (?:local )?issuer|self[- ]signed certificate"
                    r"|SSL: certificate subject name|certificate (?:has expired|is not yet valid)"),
    ("dns", r"Could not resolve (?:host|proxy)|Temporary failure in name resolution|Name or service not known"),
    ("conexion", r"Failed to connect|Connection (?:refused|timed out|reset)|Couldn't connect|Operation timed out"
                 r"|SSL connect error|SSL_ERROR_SYSCALL|Empty reply|No route to host|Network is unreachable"),
    ("401", r"error: 401|could not read (?:Username|Password)|Authentication failed|Invalid username or (?:token|password)"),
    ("403", r"error: 403"),
    ("404", r"error: 404|[Rr]epository '[^']*' not found|Repository not found"),
    ("422", r"error: 422"),
    ("429", r"error: 429|Too Many Requests"),
    ("rama", r"Remote branch .* not found"),
)
MENSAJES = {
    "certificado": "El certificado del servidor Git no es de confianza. Si usa una CA propia, definí OMEGA_CA_BUNDLE "
                   "con el PEM de la CA (docs/INTEGRACIONES_CONFIGURABLES.md).",
    "dns": "No se pudo resolver el nombre del servidor Git (DNS). Revisá el dominio del repositorio.",
    "conexion": "No se pudo conectar con el servidor Git: conexión rechazada o sin respuesta.",
    "401": "Credencial inválida o vencida (HTTP 401). Rotá el secreto en Ajustes → Bóveda de secretos.",
    "403": "Sin permiso (HTTP 403): el token no puede leer este repositorio o el servidor limitó el uso. "
           "Revisá los permisos y reintentá más tarde.",
    "404": "El repositorio o la rama no existe, o el token no tiene acceso (HTTP 404).",
    "422": "La rama no es válida (HTTP 422). Revisá su nombre.",
    "429": "Se alcanzó el límite de uso del proveedor (HTTP 429). Reintentá más tarde.",
    "rama": "La rama indicada no existe en el repositorio.",
}
MENSAJE_GENERICO = "No se pudo acceder al repositorio. Revisá repositorio, rama y token de lectura."


def _causa_git(salida):
    """Causa de un fallo de git según su salida de error, o None si no se reconoce."""
    return next((causa for causa, patron in _PATRONES_GIT if re.search(patron, salida or "")), None)


def _causa_red(exc):
    """Causa de un fallo de red de urllib: certificado, dns, conexion o None."""
    motivo = getattr(exc, "reason", exc)
    if isinstance(motivo, ssl.SSLCertVerificationError) or isinstance(exc, ssl.SSLCertVerificationError):
        return "certificado"
    if isinstance(motivo, (socket.gaierror, destinos.DestinoProhibido)) and "resolver" in str(motivo):
        return "dns"
    if isinstance(motivo, (ConnectionError, TimeoutError, socket.timeout)):
        return "conexion"
    # Errores de socket con errno (red inalcanzable, dirección no asignable, host caído): son de conexión.
    if (isinstance(motivo, OSError) and motivo.errno is not None
            and not isinstance(motivo, (ssl.SSLError, destinos.DestinoProhibido))):
        return "conexion"
    return None


def _mensaje(causa):
    return MENSAJES.get(causa, MENSAJE_GENERICO)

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
    de git no se devuelve: puede traer la URL y nunca debe llegar a un mensaje ni a un log. Solo se reconoce la
    causa del fallo (GitFallo.causa)."""
    with tempfile.TemporaryFile() as errores:
        _correr(command, env, vigilar, errores)


class GitFallo(subprocess.CalledProcessError):
    """git terminó con error. `causa` es una de las claves de MENSAJES, o None si no se reconoció."""
    causa = None


def _correr(command, env, vigilar, errores):
    proceso = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=errores, start_new_session=True)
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
        errores.seek(0)
        fallo = GitFallo(proceso.returncode, command)
        fallo.causa = _causa_git(errores.read(65536).decode("utf-8", "replace"))
        raise fallo


def _bundle_ca(home):
    """Escribe en `home` las CA del sistema más OMEGA_CA_BUNDLE y devuelve la ruta.

    git (curl) reemplaza su almacén por el archivo que recibe: sin las CA del sistema dejaría de alcanzar
    GitHub o Bitbucket en cuanto se configura una CA propia."""
    rutas = ssl.get_default_verify_paths()
    try:
        sistema = next((Path(r).read_bytes() for r in (rutas.cafile, rutas.openssl_cafile, "/etc/ssl/certs/ca-certificates.crt")
                        if r and os.path.isfile(r)), b"")
        propio = Path(config.CA_BUNDLE).read_bytes()
        destino = Path(home) / "ca-omega.pem"
        destino.write_bytes(sistema + b"\n" + propio + b"\n")
    except OSError:
        raise EntradaInvalida("No se pudo leer OMEGA_CA_BUNDLE. Revisá que el archivo exista y sea legible.") from None
    return str(destino)


def _git_env(provider, token, home):
    """Entorno de git endurecido: solo https, sin redirecciones ni hooks; el token va por variables de entorno."""
    ajustes = {"http.followRedirects": "false", "core.hooksPath": "/dev/null",
              "protocol.allow": "never", "protocol.https.allow": "always", "advice.detachedHead": "false"}
    if config.CA_BUNDLE:
        ajustes["http.sslCAInfo"] = _bundle_ca(home)
    if token:
        usuario = USUARIO.get(provider, "oauth2")
        # Por variables de entorno y no por argumentos: el token no queda visible en la lista de procesos.
        ajustes["http.extraHeader"] = "Authorization: Basic " + base64.b64encode((usuario + ":" + token).encode()).decode()
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_LFS_SKIP_SMUDGE": "1",
           "GIT_CONFIG_COUNT": str(len(ajustes))}
    for i, (key, value) in enumerate(ajustes.items()):
        env["GIT_CONFIG_KEY_%d" % i], env["GIT_CONFIG_VALUE_%d" % i] = key, value
    return env


def repositorio(url):
    """(proveedor, proyecto) de una URL https de un servidor Git permitido, o EntradaInvalida."""
    partes = urlsplit(url if isinstance(url, str) else "")
    try:
        # El puerto solo vale si host:puerto es exactamente el host declarado por el operador.
        provider = provider_for(host_de(partes))
    except ValueError:
        provider = None
    project = partes.path.strip("/").removesuffix(".git")
    if (partes.scheme != "https" or partes.username or partes.password or not provider
            or provider not in allowed_providers() or not re.fullmatch(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+", project)):
        raise EntradaInvalida("Indicá la URL https de un repositorio de un servidor Git permitido")
    return provider, project


def sondear(url, token):
    """Prueba en memoria de una credencial git* (bóveda, §3): (resultado, causa), sin clonar nada.

    El resultado es OK, EXPIRED o FAIL. EXPIRED solo con un 401: un 403 puede ser el límite de uso del servidor y
    no debe dejar el alias vencido. La causa es una clave de MENSAJES o None."""
    provider, project = repositorio(url)
    with tempfile.TemporaryDirectory() as tmp:
        try:
            r = subprocess.run(["git", "ls-remote", "--heads", "--", _url_clon(provider, project)],
                               env=_git_env(provider, token, tmp), stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, errors="replace", timeout=20, check=False)
        except subprocess.TimeoutExpired:
            return "FAIL", "conexion"
        except OSError:
            return "FAIL", None
    if r.returncode == 0:
        return "OK", None
    causa = _causa_git(r.stderr)
    return ("EXPIRED" if causa == "401" else "FAIL"), causa


def ls_remote(url, token):
    """Resultado de sondear: OK, EXPIRED o FAIL."""
    return sondear(url, token)[0]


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
                               text=True, errors="replace", timeout=30, check=False)
        except subprocess.TimeoutExpired:
            raise EntradaInvalida(_mensaje("conexion")) from None
        except OSError:
            raise EntradaInvalida("No se pudo consultar el repositorio con git ls-remote.") from None
    if r.returncode != 0:
        raise EntradaInvalida(_mensaje(_causa_git(r.stderr)))
    linea = next((l.split("\t") for l in r.stdout.splitlines() if l.endswith("\t" + ref)), None)
    if not linea or not re.fullmatch("[a-f0-9]{40}", linea[0]):
        raise EntradaInvalida("El servidor Git no confirmó el commit de la rama" +
                              (": no existe en el repositorio." if branch else ". Revisá el repositorio."))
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
        except subprocess.TimeoutExpired:
            raise EntradaInvalida("No se pudo clonar el repositorio: se agotó el tiempo. " + _mensaje("conexion")) from None
        except subprocess.CalledProcessError as exc:
            raise EntradaInvalida("No se pudo clonar el repositorio. " + _mensaje(getattr(exc, "causa", None))) from None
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
        try:
            host = host_de(u)
        except ValueError:
            host = None
        if (u.scheme != "https" or host != PROVIDERS.get(provider) or u.password or u.query or u.fragment):
            raise EntradaInvalida("Pegá la URL HTTPS del repositorio del proveedor elegido.")
        project = u.path
    return project.strip("/").removesuffix(".git")

# Valor que se registra (input_sources, manifest.run.json) cuando la fuente se baja sin credencial. Los alias de la
# bóveda son ASCII (boveda.ALIAS): nunca puede coincidir con uno real, y el gate OPA lo admite a propósito (policies/omega_gate.rego, regla fuente_anonima).
ANONIMO = "anónimo"
LIMITE_ANONIMO = ("El proveedor limitó las consultas sin credencial desde esta red (límite de uso). Esperá un rato o usá "
                  "un secreto de la bóveda; pedilo a quien tenga el permiso `ajustes`.")
SIN_ACCESO_ANONIMO = ("No se pudo leer el repositorio sin credencial: puede ser privado o no existir. Para un repositorio "
                      "privado hace falta un secreto de la bóveda; pedilo a quien tenga el permiso `ajustes`.")


def _mensaje_anonimo(causa):
    """Mensaje de un fallo sin credencial: si pudo ser por falta de acceso, dice que hace falta un secreto."""
    if causa in ("certificado", "dns", "conexion", "rama", "422"):
        return MENSAJES[causa]
    return SIN_ACCESO_ANONIMO + (" " + MENSAJES[causa] if causa in MENSAJES else "")


def credencial_git(provider, project, alias):
    """Alias opcional de la bóveda del mismo entorno, verificado con ls-remote ANTES de clonar (§4).

    Sin alias la fuente se baja de forma anónima (repositorios públicos): se verifica igual con ls-remote sin
    credencial y devuelve (None, None). Con alias falla con EntradaInvalida (precondición, no es una violación del
    gate OPA) si no existe, no es compatible con git*, está vencido o la verificación previa no da OK.
    Devuelve (alias, token)."""
    from .. import boveda
    if alias is not None and not isinstance(alias, str):
        raise EntradaInvalida("Precondición git*: el alias del secreto debe ser texto.")
    if not alias:
        resultado, causa = sondear("https://" + PROVIDERS[provider] + "/" + project, None)
        if resultado != "OK":
            raise EntradaInvalida("Precondición git*: " + _mensaje_anonimo(causa) + " No se clonó nada.")
        return None, None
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
    resultado, causa = sondear("https://" + PROVIDERS[provider] + "/" + project, token)
    if resultado != meta["last_test"]:
        boveda.marcar(alias, resultado)
    if resultado != "OK":
        raise EntradaInvalida(f"Precondición git*: «{alias}» no pasó la verificación previa. {_mensaje(causa)} "
                              "No se clonó nada.")
    return alias, token


def _marcar_vencido(alias):
    """Un 401 de la API deja el alias en EXPIRED, igual que la verificación previa."""
    from .. import boveda
    if not alias:
        return
    try:
        boveda.marcar(alias, "EXPIRED")
    except (KeyError, OSError):
        pass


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
                # GitLab no informa el tamaño sin permisos extra: ahí el tope lo aplica _clonar mientras corre (LIMITE_CLON).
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
            causa = str(exc.code) if str(exc.code) in MENSAJES else None
            if causa == "401":
                _marcar_vencido(alias)
            if not alias and exc.code == 403 and exc.headers and exc.headers.get("X-RateLimit-Remaining") == "0":
                raise EntradaInvalida(LIMITE_ANONIMO) from None
            if not alias and exc.code in (401, 403, 404):
                raise EntradaInvalida(_mensaje_anonimo(causa)) from None
            raise EntradaInvalida(_mensaje(causa) if causa else
                                  f"El proveedor respondió HTTP {exc.code}. Revisá repositorio, rama y token de lectura.") from None
        except (URLError, TimeoutError, OSError) as exc:
            motivo = getattr(exc, "reason", exc)
            causa = _causa_red(exc)
            if causa:
                raise EntradaInvalida(_mensaje(causa)) from None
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
        # manifest.run.json (§4): solo el alias («anónimo» sin credencial) y el tipo de fuente, nunca la credencial.
        con.execute("INSERT OR REPLACE INTO input_sources VALUES(?,?,?)", (result["input_id"], provider, alias or ANONIMO))
    return {**result,"repository":repository,"commit":revision,"history":history,"source_type":provider,"secretAliasUsed":alias or ANONIMO}
