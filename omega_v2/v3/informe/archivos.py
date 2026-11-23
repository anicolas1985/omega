from __future__ import annotations

import json
import os
import re
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .errores import ArchivoDemasiadoGrande, SalidaIlegible

MB = 1024 * 1024
LIMITE_JSON = 300 * MB
SHA_GIT = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
NOMBRE_ESCANEO = re.compile(r"^\d{8}-\d{6}_[0-9a-z]{1,12}$")


def leer_texto(ruta: Path, limite: int) -> str:
    tamano = ruta.stat().st_size
    if tamano > limite:
        raise ArchivoDemasiadoGrande(f"{ruta} pesa {tamano} bytes (límite {limite})")
    return ruta.read_text(encoding="utf-8", errors="replace")


def leer_json(ruta: Path, limite: int = LIMITE_JSON) -> object | None:
    """Devuelve None si el archivo está vacío; algunas herramientas no escriben nada cuando no encuentran."""
    texto = leer_texto(ruta, limite)
    if not texto.strip():
        return None
    try:
        return json.loads(texto)
    except json.JSONDecodeError as error:
        raise SalidaIlegible(f"{ruta.name}: JSON inválido ({error.msg}, línea {error.lineno})") from None


def escribir_texto(ruta: Path, texto: str) -> None:
    # Escritura atómica: un corte a mitad de camino no deja un informe a medias.
    ruta.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporal = tempfile.mkstemp(dir=ruta.parent, prefix=f".{ruta.name}.")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as archivo:
            archivo.write(texto)
        os.replace(temporal, ruta)
    except OSError:
        Path(temporal).unlink(missing_ok=True)
        raise


def escribir_json(ruta: Path, datos: object) -> None:
    escribir_texto(ruta, json.dumps(datos, ensure_ascii=False, indent=2) + "\n")


def leer_commit(repo: Path) -> tuple[str, str]:
    """Lee commit y rama de .git sin invocar git (evita el chequeo de 'dubious ownership' al correr como root)."""
    git = repo / ".git"
    if git.is_file():
        contenido = leer_texto(git, 4096).strip()
        if not contenido.startswith("gitdir:"):
            return "", ""
        git = (repo / contenido.split(":", 1)[1].strip()).resolve()
    cabecera = git / "HEAD"
    if not cabecera.is_file():
        return "", ""
    head = leer_texto(cabecera, 4096).strip()
    if not head.startswith("ref:"):
        return (head, "") if SHA_GIT.match(head) else ("", "")
    referencia = head.split(":", 1)[1].strip()
    rama = referencia.removeprefix("refs/heads/")
    return _resolver_referencia(git, referencia), rama


def _resolver_referencia(git: Path, referencia: str) -> str:
    if ".." in referencia:
        return ""
    suelta = git / referencia
    if suelta.is_file():
        valor = leer_texto(suelta, 4096).strip()
        return valor if SHA_GIT.match(valor) else ""
    empaquetadas = git / "packed-refs"
    if not empaquetadas.is_file():
        return ""
    for linea in leer_texto(empaquetadas, 50 * MB).splitlines():
        partes = linea.split(" ", 1)
        if len(partes) == 2 and partes[1] == referencia and SHA_GIT.match(partes[0]):
            return partes[0]
    return ""


def nombre_escaneo(momento: datetime, commit: str) -> str:
    if momento.tzinfo is None:
        raise ValueError("el momento del escaneo debe tener zona horaria")
    corto = commit[:7] if SHA_GIT.match(commit) else "sincommit"
    return f"{momento.astimezone(timezone.utc):%Y%m%d-%H%M%S}_{corto}"


def escaneos_de_repo(dir_repo: Path) -> list[Path]:
    if not dir_repo.is_dir():
        return []
    return sorted(p for p in dir_repo.iterdir() if p.is_dir() and NOMBRE_ESCANEO.match(p.name))


def escaneo_anterior(dir_escaneo: Path) -> Path | None:
    previos = [p for p in escaneos_de_repo(dir_escaneo.parent) if p.name < dir_escaneo.name]
    return previos[-1] if previos else None


def leer_ultimo(dir_repo: Path) -> Path | None:
    marcador = dir_repo / "ultimo.txt"
    if not marcador.is_file():
        return None
    nombre = leer_texto(marcador, 256).strip()
    if not NOMBRE_ESCANEO.match(nombre):
        return None
    destino = dir_repo / nombre
    return destino if destino.is_dir() else None


def comprimir(directorio: Path, destino: Path) -> None:
    temporal = destino.with_name(f".{destino.name}.tmp")
    with zipfile.ZipFile(temporal, "w", compression=zipfile.ZIP_DEFLATED) as zipf:
        for ruta in sorted(directorio.rglob("*")):
            # Los enlaces simbólicos no se siguen: podrían apuntar fuera del escaneo.
            if ruta.is_symlink() or not ruta.is_file():
                continue
            zipf.write(ruta, Path(directorio.name) / ruta.relative_to(directorio))
    os.replace(temporal, destino)


def cambiar_propietario(raiz: Path, uid: int, gid: int) -> None:
    os.chown(raiz, uid, gid, follow_symlinks=False)
    for actual, carpetas, archivos in os.walk(raiz):
        for nombre in carpetas + archivos:
            os.chown(os.path.join(actual, nombre), uid, gid, follow_symlinks=False)


def devolver_propiedad(*rutas: Path) -> None:
    """Si corrimos con sudo, los informes vuelven a ser del usuario que lo invocó."""
    if os.geteuid() != 0:
        return
    uid, gid = os.environ.get("SUDO_UID", ""), os.environ.get("SUDO_GID", "")
    if not (uid.isdigit() and gid.isdigit()):
        return
    for ruta in rutas:
        if ruta.exists():
            cambiar_propietario(ruta, int(uid), int(gid))


def ahora_utc() -> datetime:
    return datetime.now(timezone.utc)
