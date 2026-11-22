#!/usr/bin/env bash
# Bootstrap puntual de la UX v2 desde Ganimede. No altera OMEGA base.
set -Eeuo pipefail
CTX=k3d-security-lab
NS=omega-poc
RAIZ="$(cd "$(dirname "$0")/../.." && pwd)"

[[ "$(hostname -s)" == "ganimede" ]] || { echo "ERROR: ejecutar exclusivamente en Ganimede" >&2; exit 2; }
command -v kubectl >/dev/null || { echo "ERROR: falta kubectl" >&2; exit 2; }
kubectl --context "$CTX" get node >/dev/null
[[ "$(kubectl --context "$CTX" -n argocd get application omega-poc -o jsonpath='{.status.sync.status}')" == "Synced" ]] || {
  echo "ERROR: OMEGA base no está Synced" >&2; exit 2;
}
[[ "$(kubectl --context "$CTX" -n argocd get application omega-poc -o jsonpath='{.status.health.status}')" == "Healthy" ]] || {
  echo "ERROR: OMEGA base no está Healthy" >&2; exit 2;
}
kubectl --context "$CTX" -n "$NS" rollout status deployment/omega --timeout=60s
[[ "$(kubectl --context "$CTX" -n "$NS" get pvc omega-datos -o jsonpath='{.status.phase}')" == "Bound" ]] || {
  echo "ERROR: PVC omega-datos no está Bound" >&2; exit 2;
}
test -f "$RAIZ/infra/k8s/omega-ux-preview/deployment.yaml" || {
  echo "ERROR: falta deployment.yaml de preview" >&2; exit 2;
}
python3 - "$RAIZ/infra/k8s/omega-ux-preview/deployment.yaml" <<'PY'
import pathlib, re, sys
s = pathlib.Path(sys.argv[1]).read_text()
m = re.search(r'^\s*image:\s*(ghcr\.io/anicolas1985/omega-ux-preview@sha256:[a-f0-9]{64})\s*$', s, re.M)
if not m:
    raise SystemExit("ERROR: imagen preview no está fijada por digest SHA-256")
print("Imagen: " + m.group(1))
PY
kubectl --context "$CTX" apply -f "$RAIZ/ops/ux-preview/application.yaml"
kubectl --context "$CTX" -n argocd patch application omega-ux-preview --type merge \
  -p '{"operation":{"sync":{"revision":"feature/omega-v2-ux","prune":false}}}'
echo "Sincronización solicitada solo para omega-ux-preview."
echo "Comprobar: kubectl -n argocd get application omega-ux-preview"
echo "Comprobar: kubectl -n omega-poc rollout status deployment/omega-ux-preview --timeout=300s"
echo "Abrir: kubectl -n omega-poc port-forward deployment/omega-ux-preview 18081:8080"
echo "URL: http://127.0.0.1:18081/v2"
