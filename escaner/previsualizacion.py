"""Vista previa efímera de importaciones masivas.

El lote permanece oculto en /datos/repos y se elimina al confirmar o cancelar.
Nunca se extrae durante la vista previa. La confirmación vuelve a validar archivo,
SHA-256, destinos y pertenencia antes de publicar repositorios.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import time
from pathlib import Path

from . import colecciones, importacion, programacion as prog, repos

VIDA_SEGUNDOS = 30 * 60
ID = re.compile(r"^[0-9a-f]{32}$")


def _rutas(base: Path, identificador: str) -> tuple[Path, Path]:
    if not ID.fullmatch(identificador):
        raise repos.ErrorRepo("La vista previa solicitada no existe.")
    prefijo = f".previa-{identificador}"
    return base / (prefijo + ".archivo"), base / (prefijo + ".json")


def limpiar(base: Path) -> None:
    """Elimina vistas previas expiradas. No toca otras carpetas ni cargas recientes."""
    if not base.is_dir():
        return
    ahora = time.time()
    for archivo in base.iterdir():
        if not re.fullmatch(r"\.previa-[0-9a-f]{32}\.(archivo|json)", archivo.name):
            continue
        try:
            if archivo.is_symlink() or (archivo.is_file() and ahora - archivo.stat().st_mtime > VIDA_SEGUNDOS):
                archivo.unlink(missing_ok=True)
        except OSError:
            continue


def crear(base: Path, subido: Path, original: str, sha: str, clave: str) -> str:
    """Valida el índice y traslada el comprimido a staging después del upload."""
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise repos.ErrorRepo("No se pudo verificar la integridad del archivo.")
    plan = importacion.previsualizar(base, subido, original)
    identificador = secrets.token_hex(16)
    archivo, metadatos = _rutas(base, identificador)
    try:
        os.replace(subido, archivo)
        prog.escribir(metadatos, {
            "creado": time.time(), "original": Path(original).name[:200],
            "sha256": sha, "coleccion": clave, "modo": "varios",
            "repos": plan["repos"], "total_bytes": plan["total_bytes"],
        })
    except BaseException:
        archivo.unlink(missing_ok=True)
        metadatos.unlink(missing_ok=True)
        raise
    return identificador


def cargar(base: Path, identificador: str) -> dict:
    archivo, meta = _rutas(base, identificador)
    if not archivo.is_file() or not meta.is_file() or archivo.is_symlink() or meta.is_symlink():
        raise repos.ErrorRepo("La vista previa ya no está disponible.")
    try:
        datos = prog.leer(meta, {})
    except (OSError, prog.ErrorProgramacion):
        raise repos.ErrorRepo("La vista previa está dañada.") from None
    if not isinstance(datos, dict) or datos.get("modo") != "varios" or not isinstance(datos.get("repos"), list):
        raise repos.ErrorRepo("La vista previa está dañada.")
    creado = datos.get("creado")
    if not isinstance(creado, (float, int)) or not 0 <= time.time() - creado <= VIDA_SEGUNDOS:
        cancelar(base, identificador)
        raise repos.ErrorRepo("La vista previa venció. Volvé a subir el archivo.")
    return datos


def cancelar(base: Path, identificador: str) -> None:
    archivo, meta = _rutas(base, identificador)
    archivo.unlink(missing_ok=True)
    meta.unlink(missing_ok=True)


def confirmar(base: Path, config: Path, identificador: str) -> tuple[list[tuple[str, int]], str]:
    """Confirma tras verificar que siguen siendo válidos los nombres mostrados."""
    datos = cargar(base, identificador)
    archivo, _ = _rutas(base, identificador)
    grupo = str(datos.get("coleccion") or "")
    colecciones.validar_destino(config, grupo)
    sha = hashlib.sha256()
    with archivo.open("rb") as fuente:
        for bloque in iter(lambda: fuente.read(1024 * 1024), b""):
            sha.update(bloque)
    if not secrets.compare_digest(sha.hexdigest(), str(datos.get("sha256", ""))):
        raise repos.ErrorRepo("La integridad del archivo cambió: cancelá y volvé a subirlo.")
    plan = importacion.previsualizar(base, archivo, str(datos["original"]))
    if plan["repos"] != datos["repos"] or plan["total_bytes"] != datos["total_bytes"]:
        raise repos.ErrorRepo("Cambió el destino de algún repositorio: cancelá y volvé a subir el archivo.")
    nuevos = importacion.importar(base, archivo, str(datos["original"]), modo="varios",
                                  sha256=sha.hexdigest())
    try:
        colecciones.asignar(config, base, grupo, [nombre for nombre, _ in nuevos])
    except BaseException:
        for nombre, _ in nuevos:
            repos.borrar(base, nombre)
        raise
    cancelar(base, identificador)
    return nuevos, grupo
