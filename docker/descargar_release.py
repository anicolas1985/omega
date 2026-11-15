#!/usr/bin/env python3
"""Baja un binario de un release de GitHub y lo verifica por sha256 antes de instalarlo.

Se usa solo durante el build de la imagen. Compara el archivo bajado contra el archivo
de checksums publicado en el mismo release y, si la API lo informa, también contra el
digest que GitHub calcula para el asset. Si algo no coincide, el build falla.

Si el build recibe el secreto "github_token" (docker build --secret id=github_token,...), las
consultas a api.github.com van autenticadas y no chocan con el límite de 60 por hora. El token se
manda solo a api.github.com, nunca a los servidores de descarga, y no queda en la imagen.

Uso:
  descargar_release.py --destino DIR --registro ARCHIVO.json NOMBRE REPO TAG REGEX_ASSET [BINARIO]
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

API = "https://api.github.com/repos/{repo}/releases/tags/{tag}"
REGEX_CHECKSUMS = re.compile(r"(checksums|sha256sums)(\.txt)?$", re.IGNORECASE)
LIMITE_BYTES = 600 * 1024 * 1024
INTENTOS = 3
RUTA_TOKEN = Path("/run/secrets/github_token")


class ErrorDescarga(Exception):
    pass


def token_github() -> str:
    try:
        return RUTA_TOKEN.read_text().strip()
    except OSError:
        return ""


def encabezados(url: str, aceptar: str) -> dict[str, str]:
    """El token va solo a la API: las descargas redirigen a otros servidores y no deben recibirlo."""
    datos = {"User-Agent": "omega-build", "Accept": aceptar}
    if urllib.parse.urlsplit(url).hostname == "api.github.com":
        token = token_github()
        if token:
            datos["Authorization"] = f"Bearer {token}"
    return datos


def abrir(url: str, aceptar: str) -> bytes:
    pedido = urllib.request.Request(url, headers=encabezados(url, aceptar))
    for intento in range(1, INTENTOS + 1):
        try:
            with urllib.request.urlopen(pedido, timeout=180) as respuesta:
                datos = respuesta.read(LIMITE_BYTES + 1)
            if len(datos) > LIMITE_BYTES:
                raise ErrorDescarga(f"{url} supera {LIMITE_BYTES} bytes")
            return datos
        except urllib.error.HTTPError as error:
            if error.code in (403, 429):
                raise ErrorDescarga(
                    f"GitHub rechazó el pedido (HTTP {error.code}) a {url}. Suele ser el límite de 60 consultas "
                    "por hora sin autenticar: esperá una hora y volvé a construir, o construí pasando un token "
                    "de solo lectura como secreto github_token.") from None
            if error.code == 404:
                raise ErrorDescarga(f"no existe {url} (¿versión mal escrita en versiones.env?)") from None
            ultimo = error
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            ultimo = error
        if intento < INTENTOS:
            time.sleep(5 * intento)
    raise ErrorDescarga(f"no se pudo bajar {url}: {ultimo}")


def elegir_asset(assets: list[dict], patron: re.Pattern) -> dict:
    candidatos = [a for a in assets if patron.search(a.get("name", ""))]
    if len(candidatos) != 1:
        nombres = ", ".join(a.get("name", "?") for a in assets)
        raise ErrorDescarga(f"se esperaba un asset que coincida con {patron.pattern!r} y hay {len(candidatos)}: {nombres}")
    return candidatos[0]


def sha256_publicado(checksums: str, nombre: str) -> str:
    for linea in checksums.splitlines():
        partes = linea.split()
        if len(partes) == 2 and partes[1].lstrip("*") == nombre and re.fullmatch(r"[0-9a-fA-F]{64}", partes[0]):
            return partes[0].lower()
    raise ErrorDescarga(f"el archivo de checksums no tiene una línea para {nombre}")


def extraer_binario(datos: bytes, nombre_asset: str, binario: str) -> bytes:
    if not nombre_asset.endswith((".tar.gz", ".tgz")):
        return datos
    with tarfile.open(fileobj=io.BytesIO(datos), mode="r:gz") as tar:
        miembros = [m for m in tar.getmembers() if m.isfile() and Path(m.name).name == binario]
        if len(miembros) != 1:
            raise ErrorDescarga(f"{nombre_asset} no trae exactamente un archivo {binario}")
        archivo = tar.extractfile(miembros[0])
        if archivo is None:
            raise ErrorDescarga(f"no se pudo leer {binario} dentro de {nombre_asset}")
        return archivo.read()


def instalar(nombre: str, repo: str, tag: str, regex_asset: str, binario: str, destino: Path,
             bajar: Callable[[str, str], bytes] = abrir) -> dict:
    release = json.loads(bajar(API.format(repo=repo, tag=tag), "application/vnd.github+json"))
    assets = release.get("assets") or []
    asset = elegir_asset(assets, re.compile(regex_asset))
    sumas = elegir_asset(assets, REGEX_CHECKSUMS)

    datos = bajar(asset["browser_download_url"], "application/octet-stream")
    calculado = hashlib.sha256(datos).hexdigest()
    publicado = sha256_publicado(bajar(sumas["browser_download_url"], "application/octet-stream").decode(), asset["name"])
    if calculado != publicado:
        raise ErrorDescarga(f"{asset['name']}: sha256 {calculado} no coincide con el publicado {publicado}")
    digest_api = str(asset.get("digest") or "")
    if digest_api.startswith("sha256:") and digest_api[7:].lower() != calculado:
        raise ErrorDescarga(f"{asset['name']}: sha256 no coincide con el digest que informa GitHub")

    destino.mkdir(parents=True, exist_ok=True)
    salida = destino / binario
    salida.write_bytes(extraer_binario(datos, asset["name"], binario))
    salida.chmod(0o755)
    print(f"  {nombre} {tag}: {asset['name']} verificado (sha256 {calculado[:16]}…)")
    return {"version": tag.lstrip("v"), "repo": repo, "asset": asset["name"], "sha256": calculado}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--destino", type=Path, required=True)
    p.add_argument("--registro", type=Path, required=True, help="JSON donde se anota versión y sha256 de cada binario")
    p.add_argument("nombre")
    p.add_argument("repo")
    p.add_argument("tag")
    p.add_argument("regex_asset")
    p.add_argument("binario", nargs="?")
    args = p.parse_args(argv)
    if not args.tag.strip("v"):
        print(f"ERROR: falta la versión de {args.nombre} (revisá versiones.env y usá ./construir.sh)", file=sys.stderr)
        return 1
    try:
        dato = instalar(args.nombre, args.repo, args.tag, args.regex_asset, args.binario or args.nombre, args.destino)
    except (ErrorDescarga, ValueError, KeyError, tarfile.TarError) as error:
        print(f"ERROR: {args.nombre}: {error}", file=sys.stderr)
        return 1
    registro = json.loads(args.registro.read_text()) if args.registro.is_file() else {}
    registro[args.nombre] = dato
    args.registro.write_text(json.dumps(registro, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
