"""La carpeta de repos disponibles: /datos/repos.

Cada subcarpeta directa es un repo entero listo para escanear, sin importar de dónde salió:
  - los que clona el escaneo único quedan ahí después de escanear, para volver a usarlos sin el token;
  - los que la persona copia a mano (la carpeta se monta desde la máquina) valen igual.

Las carpetas que empiezan con punto son de trabajo de Omega (clones a medio bajar) y no se listan.
"""
from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

NOMBRE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
LIMITE_ENTRADAS = 200_000
LIMITE_REPOS = 200


class ErrorRepo(Exception):
    """El repo pedido no existe o el nombre no sirve."""


@dataclass(frozen=True)
class RepoLocal:
    nombre: str
    ruta: Path
    archivos: int
    bytes: int
    aproximado: bool
    rama: str
    commit: str
    modificado: float

    @property
    def tamanio(self) -> str:
        valor = float(self.bytes)
        for unidad in ("B", "KB", "MB", "GB"):
            if valor < 1024 or unidad == "GB":
                return f"{valor:.0f} {unidad}" if unidad in ("B", "KB") else f"{valor:.1f} {unidad}"
            valor /= 1024
        return f"{valor:.1f} GB"


def nombre_valido(nombre: str) -> bool:
    return bool(NOMBRE.match(nombre)) and nombre not in (".", "..")


def ruta_de(base: Path, nombre: str) -> Path:
    """La carpeta del repo, validando que no se salga de `base`. Lanza ErrorRepo si no sirve."""
    if not nombre_valido(nombre):
        raise ErrorRepo(f"nombre de repo inválido: {nombre!r} (letras, números, punto, guion y guion bajo)")
    destino = base / nombre
    if not destino.is_dir() or destino.is_symlink() or destino.resolve().parent != base.resolve():
        raise ErrorRepo(f"no hay ningún repo que se llame {nombre!r} en la carpeta de repos")
    return destino


def medir(ruta: Path) -> tuple[int, int, bool]:
    """(archivos, bytes, aproximado). Corta en LIMITE_ENTRADAS para no colgarse con un repo enorme."""
    archivos = total = 0
    for actual, carpetas, nombres in os.walk(ruta, onerror=lambda _: None):
        carpetas[:] = [c for c in carpetas if not os.path.islink(os.path.join(actual, c))]
        for nombre in nombres:
            archivos += 1
            try:
                info = os.lstat(os.path.join(actual, nombre))
            except OSError:
                continue
            total += info.st_size
            if archivos >= LIMITE_ENTRADAS:
                return archivos, total, True
    return archivos, total, False


def info_git(ruta: Path) -> tuple[str, str]:
    """(rama, commit) leyendo .git, sin invocar git. Devuelve ('', '') si no es un repo de git."""
    git = ruta / ".git"
    cabeza = git / "HEAD"
    if not cabeza.is_file():
        return "", ""
    try:
        texto = cabeza.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return "", ""
    if not texto.startswith("ref:"):
        return "(sin rama)", texto[:40]
    referencia = texto.split(maxsplit=1)[-1]
    rama = referencia.rsplit("/", 1)[-1]
    archivo = git / referencia
    try:
        if archivo.is_file():
            return rama, archivo.read_text(encoding="utf-8", errors="replace").strip()[:40]
        empaquetadas = (git / "packed-refs").read_text(encoding="utf-8", errors="replace")
        for linea in empaquetadas.splitlines():
            partes = linea.split()
            if len(partes) == 2 and partes[1] == referencia:
                return rama, partes[0][:40]
    except OSError:
        pass
    return rama, ""


def leer(base: Path, nombre: str) -> RepoLocal:
    ruta = ruta_de(base, nombre)
    archivos, bytes_, aproximado = medir(ruta)
    rama, commit = info_git(ruta)
    return RepoLocal(nombre, ruta, archivos, bytes_, aproximado, rama, commit, ruta.stat().st_mtime)


def listar(base: Path) -> list[RepoLocal]:
    """Los repos disponibles, del más nuevo al más viejo."""
    if not base.is_dir():
        return []
    repos = []
    for entrada in sorted(base.iterdir()):
        if entrada.name.startswith(".") or entrada.is_symlink() or not entrada.is_dir() or not nombre_valido(entrada.name):
            continue
        try:
            repos.append(leer(base, entrada.name))
        except (ErrorRepo, OSError):
            continue
        if len(repos) >= LIMITE_REPOS:
            break
    return sorted(repos, key=lambda r: r.modificado, reverse=True)


def nombre_libre(base: Path, deseado: str) -> str:
    """Un nombre que no choque con un repo que ya está (repo, repo-2, repo-3...)."""
    limpio = re.sub(r"[^A-Za-z0-9._-]", "-", deseado).strip("-.") or "repo"
    limpio = limpio[:70]
    if not (base / limpio).exists():
        return limpio
    for n in range(2, 100):
        candidato = f"{limpio}-{n}"
        if not (base / candidato).exists():
            return candidato
    raise ErrorRepo(f"ya hay demasiados repos que se llaman {limpio}")


def borrar(base: Path, nombre: str) -> None:
    """Borra la carpeta del repo. Si el sistema no deja (permisos), lo dice en vez de hacer de cuenta que sí."""
    ruta = ruta_de(base, nombre)
    shutil.rmtree(ruta, ignore_errors=True)
    if ruta.exists():
        raise ErrorRepo(f"no se pudo borrar {nombre}: Omega no tiene permiso sobre esa carpeta. "
                        f"Suele pasar con repos copiados a mano; borralos desde la máquina con: rm -rf repos/{nombre}")


def se_puede_escribir(base: Path) -> bool:
    """Si Omega puede dejar un repo clonado en la carpeta. Sin esto, el escaneo único falla al clonar."""
    return base.is_dir() and os.access(base, os.W_OK | os.X_OK)
