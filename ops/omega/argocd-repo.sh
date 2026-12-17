#!/usr/bin/env bash
# Cambia en un solo paso la URL del repositorio GitOps en las Applications y AppProjects de Argo CD
# (ops/argocd y el ApplicationSet). Sin --aplicar solo muestra qué cambiaría.
# El overlay corporativo no la usa: su Application (ops/omega/argocd-corporativo.yaml) la declara aparte.
#
# Uso: ops/omega/argocd-repo.sh [--aplicar] https://github.com/<organizacion>/<repositorio>.git
set -Eeuo pipefail
RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APLICAR=0
if [[ "${1:-}" == --aplicar ]]; then APLICAR=1; shift; fi
NUEVA="${1:-}"
[[ $# -eq 1 && "$NUEVA" =~ ^https://[a-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.git$ ]] || {
  echo "Uso: $0 [--aplicar] https://host/organizacion/repositorio.git" >&2; exit 2; }
ARCHIVOS=("$RAIZ/ops/argocd/root.yaml" "$RAIZ"/ops/argocd/apps/*.yaml "$RAIZ/ops/omega/argocd-applicationset.yaml")
# La URL vigente es la de la aplicación raíz; el resto debe coincidir con ella.
ACTUAL="$(sed -n 's/^ *repoURL: *\(https:\/\/[^ ]*omega\.git\) *$/\1/p' "$RAIZ/ops/argocd/root.yaml")"
[[ -n "$ACTUAL" ]] || { echo "No se encontró repoURL en ops/argocd/root.yaml" >&2; exit 2; }
[[ "$ACTUAL" != "$NUEVA" ]] || { echo "Los manifiestos ya apuntan a $NUEVA"; exit 0; }
python3 - "$APLICAR" "$ACTUAL" "$NUEVA" "${ARCHIVOS[@]}" <<'PY'
import re, sys
from pathlib import Path
aplicar, actual, nueva, *archivos = sys.argv[1:]
total = 0
for nombre in archivos:
    ruta = Path(nombre)
    texto = ruta.read_text()
    n = texto.count(actual)
    # Cualquier otra URL de este repositorio (otra grafía) indica un archivo fuera de sincronía.
    otras = [u for u in re.findall(r"https://github\.com/[^\s\"']+/omega\.git", texto) if u != actual]
    if otras:
        raise SystemExit(f"{ruta}: repoURL distinta de la vigente: {otras[0]}")
    if n:
        total += n
        print(f"{ruta.relative_to(Path.cwd()) if ruta.is_relative_to(Path.cwd()) else ruta}: {n}")
        if aplicar == "1":
            ruta.write_text(texto.replace(actual, nueva))
print(f"{actual} -> {nueva}: {total} aparición(es)" + ("" if aplicar == "1" else " (simulación; usá --aplicar)"))
PY
