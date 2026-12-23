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
SQUASH = re.compile(r"^(.+?)\s+\(#(\d+)\)$")  # squash and merge: «título (#N)»
SEP_CAMPO, SEP_REG = "\x1f", "\x1e"


def interpretar(salida: str) -> list[dict]:
    """Convierte la salida de `git log` en cambios: merges «Merge pull request #N» y squash «título (#N)»; ignora el resto."""
    cambios = []
    for registro in salida.split(SEP_REG):
        partes = registro.strip("\n").split(SEP_CAMPO)
        if len(partes) != 4:
            continue
        sha, fecha, asunto, cuerpo = partes
        asunto = asunto.strip()
        m = MERGE.match(asunto)
        if m:
            pr = int(m.group(1))
            titulo = next((linea.strip() for linea in cuerpo.splitlines() if linea.strip()), asunto)
        elif (m := SQUASH.match(asunto)):
            titulo, pr = m.group(1), int(m.group(2))
        else:
            continue
        cambios.append({"pr": pr, "titulo": titulo[:300], "fecha": fecha.strip(), "sha": sha.strip()[:7]})
    return cambios


def generar(maximo: int, commit: str | None, repo: Path = RAIZ) -> dict:
    formato = f"%H{SEP_CAMPO}%cI{SEP_CAMPO}%s{SEP_CAMPO}%b{SEP_REG}"
    # --first-parent: solo lo que entró directo a la rama construida (merge o squash). --grep descarta de antemano los
    # commits que no parecen de PR; el margen ×3 cubre los falsos positivos que `interpretar` descarta después.
    log = subprocess.run(["git", "-C", str(repo), "log", "--first-parent", "-E", "--grep=^Merge pull request #[0-9]+ from ",
                          "--grep=\\(#[0-9]+\\)$", f"-n{maximo * 3}", f"--format={formato}"],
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
    if not datos["cambios"]:
        print("aviso: el historial no tiene merges ni squash de PR (¿checkout superficial?); la lista queda vacía", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
