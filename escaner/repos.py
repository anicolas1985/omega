"""La carpeta de repos disponibles: /datos/repos.

Cada subcarpeta directa es un repo entero listo para escanear, sin importar de dónde salió:
  - los que clona el escaneo único quedan ahí después de escanear, para volver a usarlos sin el token;
  - los que la persona copia a mano (la carpeta se monta desde la máquina) valen igual;
  - los que se suben como .zip desde la web: se descomprimen acá con controles (ver desde_zip) y queda anotado
    de qué archivo salieron, con su sha256, en .origen-<repo>.json.

Las carpetas que empiezan con punto son de trabajo de Omega (clones a medio bajar) y no se listan.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import time
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

NOMBRE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
LIMITE_ENTRADAS = 200_000
LIMITE_REPOS = 200
LIMITE_ZIP = 500 * 1024 ** 2               # tamaño del .zip que se sube
LIMITE_DESCOMPRIMIDO = 2 * 1024 ** 3       # lo que puede ocupar una vez descomprimido
RESERVA_DISCO = 200 * 1024 ** 2            # disco que tiene que quedar libre después de descomprimir
RESTOS = re.compile(r"^\.(subida|subiendo)-[0-9a-f]+(\.(zip|archivo))?$")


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
    origen: str = ""  # "subido de pagos.zip", para los que llegaron como .zip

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
    datos = origen_de(ruta)
    origen = f"subido de {datos.get('archivo') or 'un .zip'}" if datos else ""
    return RepoLocal(nombre, ruta, archivos, bytes_, aproximado, rama, commit, ruta.stat().st_mtime, origen)


def _archivo_origen(base: Path, nombre: str) -> Path:
    return base / f".origen-{nombre}.json"


def origen_de(ruta: Path) -> dict | None:
    """De qué .zip salió el repo (o la carpeta de adentro que se escanea), si se subió desde la web."""
    actual = ruta
    for _ in range(12):
        if actual.parent == actual:
            return None
        archivo = _archivo_origen(actual.parent, actual.name)
        if archivo.is_file():
            try:
                datos = json.loads(archivo.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
            return datos if isinstance(datos, dict) else None
        actual = actual.parent
    return None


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
    if not ruta.exists():
        _archivo_origen(base, nombre).unlink(missing_ok=True)
    if ruta.exists():
        raise ErrorRepo(f"no se pudo borrar {nombre}: Omega no tiene permiso sobre esa carpeta. "
                        f"Suele pasar con repos copiados a mano; borralos desde la máquina con: rm -rf repos/{nombre}")


def se_puede_escribir(base: Path) -> bool:
    """Si Omega puede dejar un repo clonado en la carpeta. Sin esto, el escaneo único falla al clonar."""
    return base.is_dir() and os.access(base, os.W_OK | os.X_OK)


# ------------------------------------------------------------------------------------------------- subir un .zip


def limpiar_restos(base: Path, horas: float = 6) -> None:
    """Borra lo que dejó una subida que se cortó (el proceso se reinició a mitad de camino)."""
    if not base.is_dir():
        return
    limite = time.time() - horas * 3600
    for entrada in base.iterdir():
        try:
            if RESTOS.match(entrada.name) and entrada.lstat().st_mtime < limite:
                shutil.rmtree(entrada, ignore_errors=True) if entrada.is_dir() else entrada.unlink(missing_ok=True)
        except OSError:
            continue


def _plan_zip(zipf: zipfile.ZipFile) -> tuple[list[tuple[zipfile.ZipInfo, tuple[str, ...], bool]], dict[str, int]]:
    """Qué se va a escribir y dónde. Rechaza el .zip entero ante lo que no tiene arreglo (rutas que salen de la carpeta,
    contenido cifrado, demasiado grande); saltea lo que no tiene que estar en un repo (enlaces, dispositivos)."""
    plan: list[tuple[zipfile.ZipInfo, tuple[str, ...], bool]] = []
    salteados = {"enlaces": 0, "especiales": 0}
    declarado = 0
    vistos: set[tuple[str, ...]] = set()
    for info in zipf.infolist():
        nombre = info.filename.replace("\\", "/")
        if "\x00" in nombre or re.match(r"^[A-Za-z]:", nombre) or nombre.startswith("/"):
            raise ErrorRepo(f"el .zip tiene una ruta absoluta o inválida ({nombre[:80]!r}): no se descomprime")
        partes = tuple(p for p in PurePosixPath(nombre).parts if p not in ("", "."))
        if ".." in partes:
            raise ErrorRepo(f"el .zip tiene una ruta que sale de la carpeta ({nombre[:80]!r}): no se descomprime")
        if not partes or partes[0] == "__MACOSX":
            continue
        if info.flag_bits & 0x1:
            raise ErrorRepo("el .zip tiene archivos cifrados con contraseña: Omega no los abre")
        modo = info.external_attr >> 16
        tipo = stat.S_IFMT(modo) if modo else 0
        if tipo == stat.S_IFLNK:
            salteados["enlaces"] += 1  # un enlace podría apuntar fuera de la carpeta: no se crea
            continue
        es_carpeta = info.is_dir() or tipo == stat.S_IFDIR
        if tipo not in (0, stat.S_IFREG, stat.S_IFDIR):
            salteados["especiales"] += 1
            continue
        if not es_carpeta:
            if partes in vistos:
                raise ErrorRepo(f"el .zip tiene dos veces el mismo archivo ({'/'.join(partes)[:80]}): no se descomprime")
            vistos.add(partes)
            declarado += info.file_size
        plan.append((info, partes, es_carpeta))
        if len(plan) > LIMITE_ENTRADAS:
            raise ErrorRepo(f"el .zip tiene más de {LIMITE_ENTRADAS} archivos")
        if declarado > LIMITE_DESCOMPRIMIDO:
            raise ErrorRepo(f"descomprimido ocuparía más de {LIMITE_DESCOMPRIMIDO // 1024 ** 3} GB")
    if not vistos:
        raise ErrorRepo("el .zip no tiene archivos")
    # Una sola carpeta arriba de todo (como el "Download ZIP" de GitHub): el repo es lo que hay adentro.
    primeras = {partes[0] for _, partes, _ in plan}
    if len(primeras) == 1 and all(len(partes) > 1 for _, partes, carpeta in plan if not carpeta):
        plan = [(info, partes[1:], carpeta) for info, partes, carpeta in plan if partes[1:]]
    return plan, salteados


def desde_zip(base: Path, zip_subido: Path, deseado: str, archivo_original: str, sha256: str = "") -> tuple[str, int]:
    """Descomprime un .zip subido como un repo nuevo de la carpeta. Devuelve (nombre, archivos).

    Nada queda a medias: se descomprime en una carpeta oculta y recién al final pasa a llamarse como el repo. Se
    controla lo que dice el .zip y también lo que de verdad sale de cada archivo (un .zip puede mentir los tamaños).
    """
    if not se_puede_escribir(base):
        raise ErrorRepo("Omega no puede escribir en la carpeta de repos (ver el aviso de esta página)")
    try:
        zipf = zipfile.ZipFile(zip_subido)
    except (zipfile.BadZipFile, OSError):
        raise ErrorRepo("el archivo no es un .zip válido") from None
    with zipf:
        plan, salteados = _plan_zip(zipf)
        declarado = sum(info.file_size for info, _, carpeta in plan if not carpeta)
        if shutil.disk_usage(base).free < declarado + RESERVA_DISCO:
            raise ErrorRepo("no hay disco suficiente para descomprimirlo")
        if not sha256:
            sha = hashlib.sha256()
            with zip_subido.open("rb") as archivo:
                for bloque in iter(lambda: archivo.read(1024 * 1024), b""):
                    sha.update(bloque)
            sha256 = sha.hexdigest()
        temporal = base / f".subiendo-{secrets.token_hex(8)}"
        temporal.mkdir()
        escritos = archivos = 0
        try:
            for info, partes, carpeta in plan:
                destino = temporal.joinpath(*partes)
                if carpeta:
                    destino.mkdir(parents=True, exist_ok=True)
                    continue
                destino.parent.mkdir(parents=True, exist_ok=True)
                propio = 0
                with zipf.open(info) as origen, open(destino, "xb") as salida:
                    for bloque in iter(lambda: origen.read(1024 * 1024), b""):
                        propio += len(bloque)
                        escritos += len(bloque)
                        if propio > info.file_size or escritos > LIMITE_DESCOMPRIMIDO:
                            raise ErrorRepo("el .zip descomprime más de lo que declara: no se descomprime")
                        salida.write(bloque)
                archivos += 1
            original = PurePosixPath(archivo_original.replace("\\", "/")).name
            nombre = nombre_libre(base, deseado or PurePosixPath(original).stem or "repo")
            os.rename(temporal, base / nombre)
        except (zipfile.BadZipFile, EOFError, OSError, RuntimeError, ValueError) as error:
            shutil.rmtree(temporal, ignore_errors=True)
            raise ErrorRepo(f"no se pudo descomprimir: {error}") from None
        except BaseException:
            shutil.rmtree(temporal, ignore_errors=True)
            raise
    registro = {"archivo": Path(archivo_original.replace("\\", "/")).name[:200], "sha256": sha256,
                "subido": datetime.now(timezone.utc).isoformat(timespec="seconds"), "archivos": archivos,
                "bytes": escritos, **{f"salteados_{k}": v for k, v in salteados.items() if v}}
    _archivo_origen(base, nombre).write_text(json.dumps(registro, ensure_ascii=False, indent=2), encoding="utf-8")
    return nombre, archivos
