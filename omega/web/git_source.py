"""Importación de archivos desde las APIs de GitHub.com y GitLab."""
import json
import re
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

def normalize_project(provider, project):
    if provider == "gitlab" and PROVIDERS["gitlab"] != "gitlab.com" and "://" not in project:
        raise EntradaInvalida("Usá la URL HTTPS completa de GitLab corporativo.")
    if "://" in project:
        u = urlsplit(project)
        if u.scheme != "https" or u.netloc.lower() != PROVIDERS.get(provider) or u.query or u.fragment:
            raise EntradaInvalida("Pegá la URL HTTPS del repositorio del proveedor elegido.")
        project = u.path
    return project.strip("/").removesuffix(".git")

def inspect_git(obj, desired=None):
    provider = obj.get("provider")
    project = str(obj.get("project") or "").strip().strip("/")
    branch = str(obj.get("branch") or "").strip()
    token = str(obj.get("token") or "")
    if provider not in allowed_providers():
        raise EntradaInvalida("El proveedor está deshabilitado en Ajustes.")
    project = normalize_project(provider, project)
    parts = project.split("/")
    if (provider not in ("github","gitlab") or len(parts) < 2 or provider == "github" and len(parts) != 2
            or any(not re.fullmatch(r"[\w.-]{1,120}", p, re.ASCII) or p in (".","..") for p in parts)
            or len(project) > 350 or len(branch) > 160 or any(ord(c) < 32 for c in branch+token)):
        raise EntradaInvalida("Revisá el proveedor, el proyecto (grupo/repositorio) y la rama.")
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
    return {**result,"repository":repository,"commit":revision}
