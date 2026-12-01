"""Importación de archivos desde las APIs de GitHub.com y GitLab.com."""
import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from .. import data
from . import source
from ..errores import EntradaInvalida

class ArchiveRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != "https" or url.netloc != "codeload.github.com" or req.host != "api.github.com":
            raise EntradaInvalida("El proveedor redirigió a un destino no admitido.")
        return Request(newurl, headers={"User-Agent": "OMEGA-v3"})

PROVIDERS = {"github":"github.com", "gitlab":"gitlab.com"}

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

def normalize_project(provider, project):
    if "://" in project:
        u = urlsplit(project)
        if u.scheme != "https" or u.netloc.lower() != PROVIDERS.get(provider) or u.query or u.fragment:
            raise EntradaInvalida("Pegá la URL HTTPS del repositorio del proveedor elegido.")
        project = u.path
    return project.strip("/").removesuffix(".git")

def _transmitir(response, destino) -> None:
    """Copia la respuesta a disco por partes: el ZIP nunca se carga completo en memoria."""
    total = 0
    with destino.open("wb") as out:
        while True:
            fragmento = response.read(1024 * 1024)
            if not fragmento:
                break
            total += len(fragmento)
            if total > data.MAX_ZIP:
                raise EntradaInvalida("El repositorio supera el límite de 600 MiB comprimidos")
            out.write(fragmento)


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
        url = "https://api.github.com/repos/"+project+"/zipball"+("/"+quote(branch,safe="") if branch else "")
        if token:
            headers["Authorization"] = "Bearer "+token
    else:
        url = "https://gitlab.com/api/v4/projects/"+quote(project,safe="")+"/repository/archive.zip"
        if branch:
            url += "?"+urlencode({"sha":branch})
        if token:
            headers["PRIVATE-TOKEN"] = token
    temp = data.temp_input()
    try:
        opener = build_opener(ArchiveRedirect())
        if provider == "github":
            resolve = "https://api.github.com/repos/"+project+"/commits/"+quote(branch or "HEAD",safe="")
        else:
            resolve = ("https://gitlab.com/api/v4/projects/"+quote(project,safe="")+
                       "/repository/commits/"+quote(branch or "HEAD",safe=""))
        with opener.open(Request(resolve,headers=headers),timeout=30) as response:
            commit = json.load(response)
        revision = commit.get("sha" if provider == "github" else "id")
        if not isinstance(revision,str) or not re.fullmatch("[a-f0-9]{40}",revision):
            raise EntradaInvalida("El proveedor no confirmó el commit")
        if provider == "github":
            url = "https://api.github.com/repos/"+project+"/zipball/"+revision
        else:
            url = "https://gitlab.com/api/v4/projects/"+quote(project,safe="")+"/repository/archive.zip?sha="+revision
        with opener.open(Request(url, headers=headers), timeout=30) as response:
            _transmitir(response, temp)
    except HTTPError as exc:
        temp.unlink(missing_ok=True)
        raise EntradaInvalida(f"El proveedor respondió HTTP {exc.code}. Revisá repositorio, rama y token de lectura.") from None
    except (URLError, TimeoutError, OSError):
        temp.unlink(missing_ok=True)
        raise EntradaInvalida("No se pudo descargar el repositorio desde el proveedor.") from None
    except EntradaInvalida:
        temp.unlink(missing_ok=True)
        raise
    try:
        result = source.inspect_file(temp, "application/zip", desired)
    finally:
        temp.unlink(missing_ok=True)
    repository = "https://"+PROVIDERS[provider]+"/"+project
    with data.connect() as con:
        con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)",(result["input_id"],repository,revision,branch))
    return {**result,"repository":repository,"commit":revision}
