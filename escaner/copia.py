from __future__ import annotations

import os
import shutil
import stat
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .archivos import cambiar_propietario
from .config import Identidad
from .errores import RepoDemasiadoGrande

GIB = 1024**3
LIMITE_BYTES = 5 * GIB
LIMITE_ARCHIVOS = 500_000


@dataclass(frozen=True)
class Trabajo:
    raiz: Path
    repo: Path
    salidas: Path
    enlaces_quitados: int


def medir_repo(origen: Path, limite_bytes: int = LIMITE_BYTES, limite_archivos: int = LIMITE_ARCHIVOS) -> tuple[int, int]:
    total_bytes = total_archivos = 0
    for actual, carpetas, archivos in os.walk(origen):
        carpetas[:] = [c for c in carpetas if c != ".git"]
        for nombre in archivos:
            total_archivos += 1
            total_bytes += os.lstat(os.path.join(actual, nombre)).st_size
        if total_archivos > limite_archivos:
            raise RepoDemasiadoGrande(f"{origen} tiene más de {limite_archivos} archivos")
        if total_bytes > limite_bytes:
            raise RepoDemasiadoGrande(f"{origen} supera {limite_bytes // GIB} GiB")
    return total_bytes, total_archivos


def ignorar_no_copiables(carpeta: str, nombres: list[str]) -> set[str]:
    """Fuera .git y todo lo que no sea archivo, carpeta o enlace: copiar un FIFO bloquearía la copia."""
    ignorados = {".git"}
    for nombre in nombres:
        modo = os.lstat(os.path.join(carpeta, nombre)).st_mode
        if not (stat.S_ISREG(modo) or stat.S_ISDIR(modo) or stat.S_ISLNK(modo)):
            ignorados.add(nombre)
    return ignorados


def quitar_enlaces_externos(raiz: Path) -> int:
    """Borra los enlaces simbólicos que salen de la copia.

    Un repo puede traer un enlace a /etc o al home de quien escanea; las herramientas
    lo seguirían y volcarían ese contenido en sus salidas.
    """
    raiz_real = os.path.realpath(raiz)
    quitados = 0
    for actual, carpetas, archivos in os.walk(raiz):
        for nombre in carpetas + archivos:
            ruta = os.path.join(actual, nombre)
            if not os.path.islink(ruta):
                continue
            destino = os.path.realpath(ruta)
            if os.path.commonpath([raiz_real, destino]) != raiz_real:
                os.unlink(ruta)
                quitados += 1
    return quitados


def bloquear_escritura(raiz: Path) -> None:
    for actual, carpetas, archivos in os.walk(raiz, topdown=False):
        for nombre in archivos:
            ruta = os.path.join(actual, nombre)
            if not os.path.islink(ruta):
                os.chmod(ruta, 0o444)
        for nombre in carpetas:
            ruta = os.path.join(actual, nombre)
            if not os.path.islink(ruta):
                os.chmod(ruta, 0o555)
    os.chmod(raiz, 0o555)


def _habilitar_escritura(raiz: Path) -> None:
    for actual, carpetas, _ in os.walk(raiz):
        os.chmod(actual, os.stat(actual).st_mode | stat.S_IWUSR | stat.S_IXUSR)
        for nombre in carpetas:
            ruta = os.path.join(actual, nombre)
            if not os.path.islink(ruta):
                os.chmod(ruta, os.stat(ruta).st_mode | stat.S_IWUSR | stat.S_IXUSR)


def eliminar_trabajo(raiz: Path) -> None:
    try:
        if os.geteuid() != 0:
            _habilitar_escritura(raiz)
        shutil.rmtree(raiz)
    except OSError as error:
        print(f"AVISO: no se pudo borrar la copia de trabajo {raiz}: {error}", file=sys.stderr)


@contextmanager
def copia_de_trabajo(origen: Path, base: Path | None, identidad: Identidad, conservar: bool) -> Iterator[Trabajo]:
    medir_repo(origen)
    if base is not None:
        base.mkdir(parents=True, exist_ok=True)
    raiz = Path(tempfile.mkdtemp(prefix="omega-", dir=base))
    try:
        os.chmod(raiz, 0o755)
        repo = raiz / "repo"
        shutil.copytree(origen, repo, symlinks=True, ignore=ignorar_no_copiables)
        quitados = quitar_enlaces_externos(repo)
        salidas = raiz / "salidas"
        salidas.mkdir(mode=0o700)
        os.chown(salidas, identidad.uid, identidad.gid)
        yield Trabajo(raiz, repo, salidas, quitados)
    finally:
        if conservar:
            print(f"Copia de trabajo conservada en {raiz}")
        else:
            eliminar_trabajo(raiz)


def preparar_para_herramientas(trabajo: Trabajo, identidad: Identidad, permitir_escritura: bool) -> None:
    """Deja la copia de solo lectura; con permitir_escritura, la presta al usuario de herramientas (lockfiles)."""
    if permitir_escritura:
        cambiar_propietario(trabajo.repo, identidad.uid, identidad.gid)
        return
    if os.geteuid() == 0:
        cambiar_propietario(trabajo.repo, 0, 0)
    bloquear_escritura(trabajo.repo)
