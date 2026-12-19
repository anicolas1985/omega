#!/usr/bin/env bash
# Comprueba que el digest GitOps pertenece al código del checkout actual.
# La autenticación del registro se prepara en el workflow que invoca este script.
set -Eeuo pipefail
# Raíz de OMEGA (de donde sale el registro configurado), antes de entrar al checkout que se valida.
OMEGA_RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REGISTRY="$(cd "$OMEGA_RAIZ" && python3 -c 'from omega import config; print(config.REGISTRY)')"
export REGISTRY
cd "$(git rev-parse --show-toplevel)"
FILE=infra/k8s/omega-system/deployment.yaml
image_ref() {
  python3 - "$@" <<'PY'
import os, re, sys
from pathlib import Path
raw = Path(sys.argv[1]).read_text() if len(sys.argv) > 1 else sys.stdin.read()
refs = re.findall(r'[a-z0-9][a-z0-9.:/_-]*/omega-backend@sha256:[0-9a-f]{64}(?![0-9a-f])', raw)
if len(refs) != 3 or len(set(refs)) != 1:
    raise SystemExit("GitOps: Core, Worker y OMEGA_IMAGE deben fijar el mismo digest")
print(refs[0])
PY
}
case "${1:-}" in
  imagen)
    image_ref "$FILE"
    ;;
  verificar)
    IMAGE="$(image_ref "$FILE")"
    if [[ "$IMAGE" != "$REGISTRY/"* ]]; then
      echo "GitOps: la imagen usa otro registro; se requiere construirla y promover su digest al registro configurado" >&2
      exit 3
    fi
    if ! python3 - "$FILE" "$REGISTRY" <<'PY'
import re, sys
from pathlib import Path
raw = Path(sys.argv[1]).read_text()
regs = re.findall(r'name: OMEGA_REGISTRY\s*\n\s*value: (\S+)', raw)
raise SystemExit(0 if len(regs) == 2 and set(regs) == {sys.argv[2]} else 1)
PY
    then
      echo "GitOps: OMEGA_REGISTRY debe ser actualizado a $REGISTRY" >&2
      exit 3
    fi
    if ! python3 - "$REGISTRY" <<'PY'
import re, sys
from pathlib import Path
registros = [r for f in ("job-admission.yaml", "bases-admission.yaml")
             for r in re.findall(r'name: registry\s*\n\s*expression: "\'([^\']+)\'"', Path("infra/k8s/omega-exec", f).read_text())]
raise SystemExit(0 if registros == [sys.argv[1]] * 2 else 1)
PY
    then
      echo "GitOps: la política de admisión debe usar el mismo OMEGA_REGISTRY ($REGISTRY)" >&2
      exit 3
    fi
    # Imagen ausente en el registro (por ejemplo, tras renombrar el repositorio de la imagen): se construye de nuevo.
    docker pull "$IMAGE" >/dev/null || {
      echo "GitOps: la imagen $IMAGE no está en el registro; se requiere nueva promoción" >&2; exit 3; }
    REV="$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$IMAGE")"
    SRC="$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.source" }}' "$IMAGE")"
    # Repositorio de origen esperado en la etiqueta de la imagen. Tras transferir el repositorio, las imágenes
    # viejas conservan el origen anterior: OMEGA_ORIGEN_REPO (propietario/repositorio) lo permite hasta la
    # primera promoción nueva (docs/MIGRAR_REGISTRO.md).
    ORIGEN_REPO="${OMEGA_ORIGEN_REPO:-${GITHUB_REPOSITORY:-}}"
    [[ "$ORIGEN_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || {
      echo "GitOps: definí GITHUB_REPOSITORY u OMEGA_ORIGEN_REPO (propietario/repositorio)" >&2; exit 2; }
    [[ "$SRC" == "https://github.com/$ORIGEN_REPO" && "$REV" =~ ^[0-9a-f]{40}$ ]] || {
      echo "GitOps: imagen sin origen y revision esperados" >&2; exit 2; }
    git cat-file -e "$REV^{commit}" || exit 2
    git merge-base --is-ancestor "$REV" HEAD || {
      echo "GitOps: la revision de la imagen no pertenece al historial del checkout" >&2; exit 2; }
    if git diff --quiet "$REV" HEAD -- Dockerfile .dockerignore Dockerfile.dockerignore omega/ prueba/repo-demo/; then
      echo "GitOps: imagen $IMAGE corresponde al arbol de construccion actual"
    else
      RC=$?
      [[ "$RC" == 1 ]] || exit 2
      echo "GitOps: el codigo de construccion cambio; se requiere nueva promocion" >&2
      exit 3
    fi
    ;;
  *)
    echo "Uso: $0 imagen|verificar" >&2
    exit 2
    ;;
esac
