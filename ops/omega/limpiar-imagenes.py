#!/usr/bin/env python3
"""Borra de GHCR las versiones listadas en imagenes-a-borrar.txt, salvo las que sigan en uso.

Uso: limpiar-imagenes.py DUEÑO REPO EN_USO.txt [--borrar]
EN_USO.txt: texto con los digests en uso (Git y clúster). Sin --borrar solo informa. Borrar no se puede deshacer.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

LISTA = Path(__file__).with_name("imagenes-a-borrar.txt")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def leer(texto: str) -> list[tuple[str, str, str]]:
    filas = [linea.split() for linea in texto.splitlines() if linea and not linea.startswith("#")]
    for fila in filas:
        if len(fila) != 3 or not DIGEST.fullmatch(fila[1]):
            raise ValueError("Línea inválida: " + " ".join(fila))
    return [tuple(fila) for fila in filas]


def en_uso(filas, usados: set[str]) -> list[tuple[str, str, str]]:
    """Filas cuyo digest se usa, incluidas las firmas (sha256-<digest>.sig) de una imagen en uso."""
    firma = lambda tag: tag.removesuffix(".sig").replace("-", ":", 1) if tag.endswith(".sig") else None
    return [f for f in filas if f[1] in usados or firma(f[2]) in usados]


def gh(*args: str) -> str:
    return subprocess.run(["gh", "api", *args], check=True, capture_output=True, text=True).stdout


def versiones(base: str) -> dict[str, int]:
    resultado, pagina = {}, 1
    while lote := json.loads(gh(f"{base}?per_page=100&page={pagina}")):
        resultado.update({v["name"]: v["id"] for v in lote})
        pagina += 1
    return resultado


def main() -> int:
    duenio, repo, uso = sys.argv[1:4]
    borrar = "--borrar" in sys.argv[4:]
    filas = leer(LISTA.read_text(encoding="utf-8"))
    usados = set(DIGEST.findall(Path(uso).read_text(encoding="utf-8")))
    if not usados:
        sys.exit("Sin digests en uso: la lectura de Git o del clúster falló")
    conservadas = en_uso(filas, usados)
    for fila in conservadas:
        print("en uso, se conserva", *fila)
    filas = [f for f in filas if f not in conservadas]
    fallas = 0
    for paquete in sorted({f[0] for f in filas}):
        base = f"/users/{duenio}/packages/container/{repo}%2F{paquete}/versions"
        ids = versiones(base)
        for _, digest, tag in (f for f in filas if f[0] == paquete):
            if digest not in ids:
                print("ya no está", paquete, tag)
                continue
            if borrar:
                try:
                    gh("-X", "DELETE", f"{base}/{ids[digest]}")
                except subprocess.CalledProcessError as error:
                    fallas += 1
                    print("FALLÓ", paquete, tag, error.stderr.strip())
                    continue
            print("borrada" if borrar else "se borraría", paquete, tag, digest)
    return 1 if fallas else 0


if __name__ == "__main__":
    sys.exit(main())
