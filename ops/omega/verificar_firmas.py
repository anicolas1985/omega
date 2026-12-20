#!/usr/bin/env python3
"""Verifica con cosign la firma de las imágenes de terceros que usan los motores.

Criterio de aceptación: una imagen de terceros entra solo si trae firma válida de la identidad
esperada (ops/omega/firmas.json). Si no está firmada, se construye sobre una base oficial fijada
por digest y se declara en "sobre_base_oficial". Las imágenes propias (las del registro de OMEGA_REGISTRY)
se firman keyless al publicarse (ops/omega/firmar-imagen.sh); con --propias también se verifican, contra la
identidad "propias" de la política (un workflow de este repositorio).

Estados: verificada, propia, sobre_base_oficial, sin_politica, firma_invalida.
Con --exigir el proceso termina con código 1 si queda alguna sin_politica o firma_invalida.
Con --json escribe el resultado que muestra la pestaña Imágenes de la consola (omega/firmas_estado.json).
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RAIZ))
from omega import config  # noqa: E402
POLITICA = Path(__file__).with_name("firmas.json")
REF = re.compile(r"((?:[a-z0-9.-]+\.[a-z]{2,}|localhost)(?::\d+)?/[A-Za-z0-9_./-]+)@(sha256:[0-9a-f]{64})")
FROM = re.compile(r"^FROM\s+(?:--platform=\S+\s+)?(\S+@sha256:[0-9a-f]{64})", re.M)
PROPIAS = (config.DEFAULT_REGISTRY + "/", config.REGISTRY + "/")


def _normalizar(imagen: str) -> str:
    imagen = re.sub(r":[A-Za-z0-9_.-]+$", "", imagen)  # sin etiqueta: manda el digest
    if "/" not in imagen:
        return f"docker.io/library/{imagen}"
    return imagen if "." in imagen.split("/")[0] else f"docker.io/{imagen}"


def referencias(raiz: Path = RAIZ) -> dict[str, str]:
    """Imágenes fijadas por digest en el contrato de motores, el lock y los Dockerfile."""
    encontradas: dict[str, str] = {}
    for archivo in (raiz / "omega" / "engines.py", raiz / "omega" / "engine_lock.json", raiz / "omega" / "extended_lock.json"):
        if archivo.exists():
            for nombre, digest in REF.findall(archivo.read_text()):
                encontradas[f"{nombre}@{digest}"] = nombre
    for dockerfile in sorted((raiz / "motores").glob("*/Dockerfile*")):
        for completa in FROM.findall(dockerfile.read_text()):
            nombre, digest = completa.split("@", 1)
            nombre = _normalizar(nombre)
            encontradas[f"{nombre}@{digest}"] = nombre
    return encontradas


def verificar_cosign(ref: str, identidad: str, emisor: str) -> tuple[bool, str]:
    r = subprocess.run(["cosign", "verify", "--certificate-identity-regexp", identidad,
                        "--certificate-oidc-issuer", emisor, ref],
                       capture_output=True, text=True, timeout=120)
    return r.returncode == 0, (r.stderr or r.stdout).strip().splitlines()[-1][:300] if (r.stderr or r.stdout) else ""


def evaluar(refs: dict[str, str], politica: dict, verificar=verificar_cosign, propias: bool = False) -> list[dict]:
    firmadas = {p["imagen"]: p for p in politica.get("politica", [])}
    sobre_base = set(politica.get("sobre_base_oficial", []))
    filas = []
    for ref, nombre in sorted(refs.items()):
        if nombre.startswith(PROPIAS) and propias:
            p = politica["propias"]
            ok, detalle = verificar(config.registro_imagen(ref), p["identidad_regex"], p["emisor"])
            estado = "verificada" if ok else "firma_invalida"
        elif nombre.startswith(PROPIAS):
            estado, detalle = "propia", "construida en este repositorio"
        elif nombre in firmadas:
            p = firmadas[nombre]
            ok, detalle = verificar(ref, p["identidad_regex"], p["emisor"])
            estado = "verificada" if ok else "firma_invalida"
        elif nombre in sobre_base:
            estado, detalle = "sobre_base_oficial", "sin firma: se construye sobre la base oficial fijada por digest"
        else:
            estado, detalle = "sin_politica", "agregar a 'politica' (con identidad esperada) o a 'sobre_base_oficial'"
        filas.append({"imagen": ref, "estado": estado, "detalle": detalle})
    return filas


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exigir", action="store_true", help="falla si hay sin_politica o firma_invalida")
    ap.add_argument("--politica", type=Path, default=POLITICA)
    ap.add_argument("--propias", action="store_true", help="verificar también la firma de las imágenes propias")
    ap.add_argument("--json", type=Path, help="escribir el resultado para la consola")
    args = ap.parse_args(argv)
    politica = json.loads(args.politica.read_text())
    filas = evaluar(referencias(), politica, propias=args.propias)
    if args.json:
        args.json.write_text(json.dumps({
            "verificado_en": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "identidad": politica["propias"]["identidad_regex"] if args.propias else None,
            "imagenes": {f["imagen"].rsplit("@", 1)[1]: f["estado"] for f in filas}}, indent=1) + "\n")
    for f in filas:
        print(f"{f['estado']:<19} {f['imagen']}  {f['detalle']}")
    malas = [f for f in filas if f["estado"] in ("sin_politica", "firma_invalida")]
    print(f"\n{len(filas)} imágenes; {len(malas)} sin resolver.")
    return 1 if (malas and args.exigir) else 0


if __name__ == "__main__":
    sys.exit(main())
