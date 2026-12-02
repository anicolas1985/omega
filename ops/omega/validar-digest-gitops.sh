#!/usr/bin/env bash
# Comprueba que el digest GitOps pertenece al código del checkout actual.
# La autenticación de GHCR corresponde al workflow, no a este script.
set -Eeuo pipefail
cd "$(git rev-parse --show-toplevel)"
FILE=infra/k8s/omega-system/deployment.yaml
image_ref() {
  python3 - "$@" <<'PY'
import re, sys
from pathlib import Path
raw = Path(sys.argv[1]).read_text() if len(sys.argv) > 1 else sys.stdin.read()
refs = re.findall(r'ghcr\.io/anicolas1985/omega-v2-backend@sha256:[0-9a-f]{64}(?![0-9a-f])', raw)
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
    docker pull "$IMAGE" >/dev/null
    REV="$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$IMAGE")"
    SRC="$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.source" }}' "$IMAGE")"
    [[ "$SRC" == "https://github.com/anicolas1985/omega" && "$REV" =~ ^[0-9a-f]{40}$ ]] || {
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
