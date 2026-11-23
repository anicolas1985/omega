"""Importación de archivos desde las APIs de GitHub.com y GitLab.com."""
import re
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from .. import data
from . import source

class ArchiveRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != "https" or url.netloc != "codeload.github.com" or req.host != "api.github.com":
            raise ValueError("El proveedor redirigió a un destino no admitido.")
        return Request(newurl, headers={"User-Agent": "OMEGA-v3"})

def inspect_git(obj):
    provider = obj.get("provider")
    project = str(obj.get("project") or "").strip().strip("/")
    branch = str(obj.get("branch") or "").strip()
    token = str(obj.get("token") or "")
    parts = project.split("/")
    if (provider not in ("github","gitlab") or len(parts) < 2 or provider == "github" and len(parts) != 2
            or any(not re.fullmatch(r"[\w.-]{1,120}", p, re.ASCII) or p in (".","..") for p in parts)
            or len(project) > 350 or len(branch) > 160 or any(ord(c) < 32 for c in branch+token)):
        raise ValueError("Revisá el proveedor, el proyecto (grupo/repositorio) y la rama.")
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
    try:
        with build_opener(ArchiveRedirect()).open(Request(url, headers=headers), timeout=30) as response:
            blob = response.read(data.MAX_ZIP+1)
    except HTTPError as exc:
        raise ValueError(f"El proveedor respondió HTTP {exc.code}. Revisá repositorio, rama y token de lectura.") from None
    except (URLError, TimeoutError, OSError):
        raise ValueError("No se pudo descargar el repositorio desde el proveedor.") from None
    return source.inspect(blob, "application/zip")
