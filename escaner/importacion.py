"""Importación segura de uno o varios repos desde ZIP y TAR.GZ.

El modo «varios» exige al menos dos carpetas de primer nivel, sin archivos
sueltos en la raíz. El nombre de cada carpeta representa un repositorio.
Se descomprime en staging oculto y se publica al terminar. En un error de
extracción o publicación no se conservan repositorios nuevos a medias.
No se siguen enlaces, no se conservan permisos ni se ejecuta código importado.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from . import colecciones, repos


def tipo(archivo: str) -> str:
    archivo = archivo.lower()
    if archivo.endswith(".tar.gz"):
        return "tar"
    if archivo.endswith(".zip"):
        return "zip"
    raise repos.ErrorRepo("El archivo debe terminar en .zip o .tar.gz")


def _nombre_base(archivo: str) -> str:
    simple = Path(archivo.replace("\\", "/")).name
    return simple[:-7] if simple.lower().endswith(".tar.gz") else simple[:-4]


def _partes(nombre: str) -> tuple[str, ...]:
    nombre = nombre.replace("\\", "/")
    if not nombre or "\x00" in nombre or nombre.startswith("/") or re.match(r"^[A-Za-z]:", nombre):
        raise repos.ErrorRepo("El archivo contiene rutas absolutas o inválidas.")
    partes = tuple(p for p in PurePosixPath(nombre).parts if p not in ("", "."))
    if ".." in partes or len(partes) > 40 or any(len(p) > 255 or any(ord(c) < 32 for c in p) for p in partes):
        raise repos.ErrorRepo("El archivo contiene una ruta insegura o demasiado profunda.")
    return partes


def _listar_entradas(archivo, formato: str):
    """Devuelve pares (entrada, ruta, tamaño). Los enlaces se omiten."""
    entradas = []
    vistos = set()
    total = 0
    elementos = archivo.infolist() if formato == "zip" else iter(archivo)
    contador = 0
    for info in elementos:
        contador += 1  # Contar también carpetas y enlaces: un TAR puede tener millones.
        if contador > repos.LIMITE_ENTRADAS:
            raise repos.ErrorRepo("El archivo contiene demasiadas entradas.")
        partes = _partes(info.filename if formato == "zip" else info.name)
        if not partes or partes[0] == "__MACOSX" or partes[-1] == ".DS_Store":
            continue
        if formato == "zip":
            if info.flag_bits & 0x1:
                raise repos.ErrorRepo("No se aceptan archivos cifrados.")
            modo = info.external_attr >> 16
            clase = stat.S_IFMT(modo) if modo else 0
            if clase == stat.S_IFLNK or clase not in (0, stat.S_IFREG, stat.S_IFDIR):
                continue
            carpeta = info.is_dir() or clase == stat.S_IFDIR
            tam = info.file_size
        else:
            if info.issym() or info.islnk():
                continue
            if not info.isfile() and not info.isdir():
                continue
            carpeta = info.isdir()
            tam = info.size
        if carpeta:
            continue
        if partes in vistos:
            raise repos.ErrorRepo("El archivo contiene rutas de archivo repetidas.")
        vistos.add(partes)
        total += tam
        if total > repos.LIMITE_DESCOMPRIMIDO or tam < 0:
            raise repos.ErrorRepo("El archivo excede el máximo permitido descomprimido.")
        entradas.append((info, partes, tam))
        if len(entradas) > repos.LIMITE_ENTRADAS:
            raise repos.ErrorRepo("Demasiados archivos dentro del comprimido.")
    if not entradas:
        raise repos.ErrorRepo("El archivo no contiene archivos regulares para importar.")
    return entradas, total


def _nombres_varios(base: Path, entradas: list) -> dict[str, str]:
    """Misma asignación de nombres en vista previa e importación definitiva."""
    primeras = {partes[0] for _, partes, _ in entradas}
    if len(primeras) < 2 or len(primeras) > repos.LIMITE_REPOS or any(len(partes) < 2 for _, partes, _ in entradas):
        raise repos.ErrorRepo(
            f"Para importar varios repos, usá entre 2 y {repos.LIMITE_REPOS} carpetas de primer nivel, "
            "sin archivos sueltos.")
    nombres = {p: repos.nombre_libre(base, p) for p in sorted(primeras)}
    usados = set()
    for carpeta, candidato in list(nombres.items()):
        if candidato in usados:
            for numero in range(2, 1000):
                alternativo = f"{candidato[:65]}-{numero}"
                if alternativo not in usados and not (base / alternativo).exists():
                    candidato = alternativo
                    break
            else:
                raise repos.ErrorRepo("Nombres de repositorios repetidos.")
        nombres[carpeta] = candidato
        usados.add(candidato)
    return nombres


def previsualizar(base: Path, comprimido: Path, original: str) -> dict:
    """Inspecciona un lote sin descomprimir ni escribir repositorios.

    No promete detección automática de proyectos: cada carpeta superior es un repo.
    El mismo lector, límite y asignador de nombres se vuelven a ejecutar al confirmar.
    """
    formato = tipo(original)
    if comprimido.stat().st_size > repos.LIMITE_ZIP:
        raise repos.ErrorRepo("El archivo pesa más de 500 MB.")
    try:
        archivo = zipfile.ZipFile(comprimido) if formato == "zip" else tarfile.open(comprimido, "r:gz")
        with archivo:
            entradas, total = _listar_entradas(archivo, formato)
            nombres = _nombres_varios(base, entradas)
            if shutil.disk_usage(base).free < total + repos.RESERVA_DISCO:
                raise repos.ErrorRepo("No hay espacio suficiente para importar el lote.")
            resumen = {clave: {"origen": clave, "nombre": nombre, "archivos": 0, "bytes": 0}
                       for clave, nombre in nombres.items()}
            for _, partes, tam in entradas:
                resumen[partes[0]]["archivos"] += 1
                resumen[partes[0]]["bytes"] += tam
            return {"repos": [resumen[k] for k in sorted(resumen)], "total_bytes": total}
    except (OSError, zipfile.BadZipFile, tarfile.TarError, EOFError) as error:
        raise repos.ErrorRepo(f"No se pudo inspeccionar el archivo: {error}") from None


def importar(base: Path, comprimido: Path, original: str, modo: str = "uno",
             nombre: str = "", sha256: str = "") -> list[tuple[str, int]]:
    """Importa a /datos/repos y devuelve [(nombre_repo, archivos), ...].

    En ZIP individual reutiliza el extractor probado existente para conservar
    su comportamiento. En importación múltiple y TAR.GZ utiliza la misma ruta
    controlada que nunca ejecuta tar del sistema.
    """
    if modo not in ("uno", "varios"):
        raise repos.ErrorRepo("Elegí importar un repo o varios.")
    formato = tipo(original)
    if not repos.se_puede_escribir(base):
        raise repos.ErrorRepo("Omega no puede escribir en la carpeta de repos.")
    if comprimido.stat().st_size > repos.LIMITE_ZIP:
        raise repos.ErrorRepo("El archivo pesa más de 500 MB.")
    if formato == "zip" and modo == "uno":
        n, cantidad = repos.desde_zip(base, comprimido, nombre, original, sha256)
        return [(n, cantidad)]
    if not sha256:
        h = hashlib.sha256()
        with comprimido.open("rb") as entrada:
            for bloque in iter(lambda: entrada.read(1024 * 1024), b""):
                h.update(bloque)
        sha256 = h.hexdigest()
    try:
        archivo = zipfile.ZipFile(comprimido) if formato == "zip" else tarfile.open(comprimido, "r:gz")
    except (OSError, zipfile.BadZipFile, tarfile.TarError, EOFError):
        raise repos.ErrorRepo(f"El archivo no es un {original.rsplit('.', 1)[-1]} válido.") from None
    with archivo:
        entradas, esperado = _listar_entradas(archivo, formato)
        if shutil.disk_usage(base).free < esperado + repos.RESERVA_DISCO:
            raise repos.ErrorRepo("No hay espacio suficiente para descomprimir.")
        primeras = {partes[0] for _, partes, _ in entradas}
        if modo == "varios":
            nombres = _nombres_varios(base, entradas)
        else:
            unico = repos.nombre_libre(base, nombre or _nombre_base(original) or "repo")
            nombres = {"": unico}
        temporal = base / f".subiendo-{secrets.token_hex(8)}"
        creados: list[Path] = []
        registros: list[Path] = []
        cuentas = {n: 0 for n in nombres.values()}
        bytes_por_repo = {n: 0 for n in nombres.values()}
        escritos = 0
        temporal.mkdir()
        try:
            for info, partes, declarado in entradas:
                if modo == "varios":
                    clave = partes[0]
                    partes = partes[1:]
                else:
                    clave = ""
                    if len(primeras) == 1 and all(len(p) > 1 for _, p, _ in entradas):
                        partes = partes[1:]
                if not partes:
                    raise repos.ErrorRepo("El archivo contiene una ruta incompleta.")
                destino = temporal / nombres[clave]
                ruta = destino.joinpath(*partes)
                ruta.parent.mkdir(parents=True, exist_ok=True)
                fuente = archivo.open(info) if formato == "zip" else archivo.extractfile(info)
                if fuente is None:
                    raise repos.ErrorRepo("No se pudo leer un archivo del comprimido.")
                propio = 0
                with fuente, ruta.open("xb") as salida:
                    while bloque := fuente.read(1024 * 1024):
                        propio += len(bloque)
                        escritos += len(bloque)
                        if propio > declarado or escritos > repos.LIMITE_DESCOMPRIMIDO:
                            raise repos.ErrorRepo("El archivo descomprime más de lo permitido.")
                        salida.write(bloque)
                bytes_por_repo[nombres[clave]] += propio
                if propio != declarado:
                    raise repos.ErrorRepo("El tamaño real no coincide con el declarado.")
                cuentas[nombres[clave]] += 1
            for definitivo in cuentas:
                destino = base / definitivo
                if destino.exists():
                    raise repos.ErrorRepo(f"Ya existe {definitivo}; reintentá la importación.")
                os.rename(temporal / definitivo, destino)
                creados.append(destino)
            for definitivo, cantidad in cuentas.items():
                registro = base / f".origen-{definitivo}.json"
                if registro.exists():
                    raise repos.ErrorRepo("Existe un registro de origen incompatible.")
                datos = {
                    "archivo": Path(original.replace("\\", "/")).name[:200],
                    "sha256": sha256,
                    "subido": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "archivos": cantidad,
                    "bytes": bytes_por_repo[definitivo],
                    "modo": modo,
                }
                registro.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
                registros.append(registro)
            return sorted(cuentas.items())
        except BaseException as error:
            for registro in registros:
                registro.unlink(missing_ok=True)
            for carpeta in creados:
                shutil.rmtree(carpeta, ignore_errors=True)
            if isinstance(error, (OSError, ValueError, EOFError, zipfile.BadZipFile, tarfile.TarError)):
                raise repos.ErrorRepo(f"No se pudo importar el archivo: {error}") from None
            raise
        finally:
            shutil.rmtree(temporal, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Importar repositorios sin saltear los controles de la web")
    parser.add_argument("archivo", type=Path, help="ruta dentro del contenedor al ZIP o TAR.GZ")
    parser.add_argument("--modo", choices=("uno", "varios"), default="varios")
    parser.add_argument("--nombre", default="", help="nombre opcional para importar un único repo")
    parser.add_argument("--coleccion", default="", help="ID de una colección creada previamente")
    args = parser.parse_args(argv)
    base = Path(os.environ.get("OMEGA_DATOS", "/datos")) / "repos"
    config = Path(os.environ.get("OMEGA_DATOS", "/datos")) / "config"
    try:
        colecciones.validar_destino(config, args.coleccion)
        lista = importar(base, args.archivo, args.archivo.name, args.modo, args.nombre)
        try:
            colecciones.asignar(config, base, args.coleccion, [n for n, _ in lista])
        except Exception:
            for nombre, _ in lista:
                repos.borrar(base, nombre)
            raise
        if args.coleccion:
            from .procesamiento import generar_consolidado
            generar_consolidado(Path(os.environ.get("OMEGA_DATOS", "/datos")) / "informes")
        print(json.dumps({"importados": [{"repo": n, "archivos": c} for n, c in lista],
                          "coleccion": args.coleccion}, ensure_ascii=False))
        return 0
    except (repos.ErrorRepo, colecciones.ErrorColeccion, OSError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
