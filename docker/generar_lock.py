#!/usr/bin/env python3
"""Registra las versiones que quedaron instaladas en la imagen (tools.lock.json).

En el build corre cada herramienta y falla si alguna no ejecuta: una imagen que no
puede escanear no debe llegar a construirse. Con --verificar solo muestra la tabla.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

COMANDOS = {
    "trivy": ["trivy", "--version"],
    "grype": ["grype", "version"],
    "osv-scanner": ["osv-scanner", "--version"],
    "bearer": ["bearer", "version"],
    "scorecard": ["scorecard", "version"],
    "cdxgen": ["cdxgen", "--version"],
    "checkov": ["checkov", "--version"],
    "semgrep": ["semgrep", "--version"],
    "zizmor": ["zizmor", "--version"],
    "guarddog": ["guarddog", "--version"],
    # Verificar tanto el paquete como el modelo de spaCy que usa Presidio en modo offline.
    "presidio": ["/opt/secops/venv/presidio/bin/python", "-c",
                 "import importlib.metadata as m, spacy; spacy.load('en_core_web_sm'); "
                 "print(m.version('presidio-analyzer'))"],
    "node": ["node", "--version"],
    "npm": ["npm", "--version"],
    "git": ["git", "--version"],
    "python": ["python3", "--version"],
}
VERSION = re.compile(r"\d+\.\d+\.\d+")
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def version_de(comando: list[str]) -> str | None:
    try:
        proceso = subprocess.run(comando, capture_output=True, text=True, timeout=120,
                                 env={**os.environ, "NO_COLOR": "1", "SEMGREP_ENABLE_VERSION_CHECK": "0"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proceso.returncode != 0:
        # Sin esto el build solo dice "NO EJECUTA": se muestran las últimas líneas del error para saber por qué.
        ultimas = (proceso.stderr or proceso.stdout).strip().splitlines()[-6:]
        print(f"{comando[0]} terminó en {proceso.returncode}:", *(f"    {l[:300]}" for l in ultimas), sep="\n", file=sys.stderr)
        return None
    hallada = VERSION.search(ANSI.sub("", proceso.stdout + proceso.stderr))
    return hallada.group(0) if hallada else None


def main(argv: list[str]) -> int:
    verificar = "--verificar" in argv
    home = Path(next((a for a in argv if not a.startswith("--")), "/opt/secops"))
    versiones, fallas = {}, []
    for nombre, comando in COMANDOS.items():
        version = version_de(comando)
        if version is None:
            fallas.append(nombre)
        versiones[nombre] = version or "NO EJECUTA"
    if os.environ.get("MERMAID_VERSION"):
        versiones["mermaid"] = os.environ["MERMAID_VERSION"]
    elif (home / "tools.lock.json").is_file():
        versiones["mermaid"] = json.loads((home / "tools.lock.json").read_text()).get("mermaid", "")
    if not (home / "vendor" / "mermaid.min.js").is_file():
        fallas.append("mermaid")

    for nombre, version in versiones.items():
        print(f"  {nombre:<12} {version}")
    if fallas:
        print(f"ERROR: no ejecutan: {', '.join(fallas)}", file=sys.stderr)
        return 1
    if not verificar:
        (home / "tools.lock.json").write_text(json.dumps(versiones, indent=2, sort_keys=True) + "\n")
    print("Todas las herramientas ejecutan.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
