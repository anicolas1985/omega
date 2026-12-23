#!/usr/bin/env python3
"""Genera omega/novedades.json con los últimos merges de PR del historial Git.

Lo corre CI antes de construir la imagen (git no existe en runtime). La consola lo muestra en «Novedades».
Uso: generar_novedades.py [--salida omega/novedades.json] [--max 30] [--commit SHA]
"""
import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
MERGE = re.compile(r"^Merge pull request #(\d+) from \S+$")
SEP_CAMPO, SEP_REG = "\x1f", "\x1e"


def interpretar(salida: str) -> list[dict]:
    """Convierte la salida de `git log --merges` en cambios; ignora los merges que no son de PR."""
    cambios = []
    for registro in salida.split(SEP_REG):
        partes = registro.strip("\n").split(SEP_CAMPO)
        if len(partes) != 4:
            continue
        sha, fecha, asunto, cuerpo = partes
        m = MERGE.match(asunto.strip())
        if not m:
            continue
        titulo = next((linea.strip() for linea in cuerpo.splitlines() if linea.strip()), asunto.strip())
        cambios.append({"pr": int(m.group(1)), "titulo": titulo[:300], "fecha": fecha.strip(), "sha": sha.strip()[:7]})
    return cambios


def generar(maximo: int, commit: str | None, repo: Path = RAIZ) -> dict:
    formato = f"%H{SEP_CAMPO}%cI{SEP_CAMPO}%s{SEP_CAMPO}%b{SEP_REG}"
    # --first-parent: solo los merges que entraron a la rama construida; el margen cubre los merges que no son de PR.
    log = subprocess.run(["git", "-C", str(repo), "log", "--merges", "--first-parent", f"-n{maximo * 3}", f"--format={formato}"],
                         check=True, capture_output=True, text=True).stdout
    if commit is None:
        commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    return {"commit": commit, "generado": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "cambios": interpretar(log)[:maximo]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--salida", type=Path, default=RAIZ / "omega" / "novedades.json")
    ap.add_argument("--max", type=int, default=30)
    ap.add_argument("--commit")
    args = ap.parse_args(argv)
    datos = generar(args.max, args.commit)
    args.salida.write_text(json.dumps(datos, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"{args.salida}: {len(datos['cambios'])} cambios", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
