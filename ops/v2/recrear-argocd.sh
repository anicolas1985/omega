#!/usr/bin/env bash
# Restaura componentes disponibles de OMEGA v2 sin tocar datos ni la versión antigua.
set -Eeuo pipefail
CTX="k3d-security-lab"
NS="omega-poc"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
k() { kubectl --context "$CTX" "$@"; }
fail() { echo "::error::$*" >&2; exit 1; }
diagnostico() {
  echo "=== DIAGNOSTICO ARGO CD ==="
  k -n argocd get applications -o wide || true
  k -n omega-poc get deployments,pods,pvc || true
  k -n omega-poc get events --sort-by=.metadata.creationTimestamp | tail -20 || true
}
trap diagnostico ERR
command -v kubectl >/dev/null || fail "El runner no tiene kubectl"
command -v python3 >/dev/null || fail "El runner no tiene python3"

echo "== Preflight del cluster =="
k get nodes --request-timeout=15s
k wait nodes --all --for=condition=Ready --timeout=30s
k -n argocd rollout status deployment/argocd-server --timeout=90s
k -n argocd rollout status deployment/argocd-repo-server --timeout=90s
k get namespace "$NS" >/dev/null || fail "Namespace omega-poc inexistente"
k -n "$NS" get secret omega-ghcr >/dev/null || fail "Falta imagePullSecret omega-ghcr"
[[ "$(k -n "$NS" get pvc omega-datos -o jsonpath='{.status.phase}')" == "Bound" ]] ||
  fail "El PVC omega-datos no esta Bound (no se modifica)"
FREE_KB="$(df -Pk / | awk 'NR==2 {print $4}')"
[[ "$FREE_KB" =~ ^[0-9]+$ ]] || fail "No se pudo medir espacio disponible"
(( FREE_KB >= 8 * 1024 * 1024 )) || fail "Menos de 8 GiB libres en el filesystem del runner"

echo "== Validar manifests =="
k kustomize "$ROOT/infra/k8s/omega-v2-runner" >/dev/null
k kustomize "$ROOT/infra/k8s/omega-ux-preview" >/dev/null

echo "== Registrar proyecto y aplicaciones sin legacy =="
k apply -f "$ROOT/ops/v2/argocd-aplicaciones.yaml"
k -n argocd get appproject omega-v2 >/dev/null

for app in omega-v2-runner omega-ux-preview; do
  echo "== Argo CD: $app =="
  revision="$(k -n argocd get application "$app" -o jsonpath='{.spec.source.targetRevision}')"
  [[ "$revision" == "main" ]] || fail "$app no apunta a main"
  active=1
  for _ in $(seq 1 40); do
    active="$(k -n argocd get application "$app" -o jsonpath='{.operation.sync.revision}')"
    [[ -z "$active" ]] && break
    sleep 3
  done
  [[ -z "$active" ]] || fail "Otra sincronizacion sigue activa en $app"
  k -n argocd patch application "$app" --type=merge \
    -p '{"operation":{"sync":{"revision":"main","prune":false}}}' >/dev/null
  ready=no
  for _ in $(seq 1 100); do
    state="$(k -n argocd get application "$app" -o jsonpath='{.status.sync.status}{"|"}{.status.health.status}{"|"}{.status.operationState.phase}')"
    IFS='|' read -r sync health phase <<< "$state"
    echo "$app: sync=$sync health=$health fase=$phase"
    [[ "$phase" == Failed || "$phase" == Error ]] && fail "Fallo la sincronizacion de $app"
    if [[ "$sync" == Synced && "$health" == Healthy && "$phase" == Succeeded ]]; then
      ready=yes
      break
    fi
    sleep 4
  done
  [[ "$ready" == yes ]] || fail "Timeout esperando que $app este Synced y Healthy"
done

echo "== Comprobaciones reales de despliegue =="
k -n "$NS" rollout status deployment/omega-ux-preview --timeout=240s
k -n "$NS" get serviceaccount omega-v2-worker
k -n "$NS" get role omega-v2-worker
k -n "$NS" get rolebinding omega-v2-worker
k -n "$NS" get configmap omega-v2-motores

# HTTP smoke test desde el Pod, sin exponer la UI ni usar un puerto local persistente.
k -n "$NS" exec deployment/omega-ux-preview -- python3 -c '
import urllib.request
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
for p in ("/salud", "/v2", "/v2/evaluaciones"):
    with http.open("http://127.0.0.1:8080" + p, timeout=10) as r:
        print(p, r.status)
        assert r.status == 200
'

echo "== Final =="
k -n argocd get applications omega-v2-runner omega-ux-preview
k -n "$NS" get deployment omega-ux-preview
echo "La UI v2 esta desplegada. El Runner es aun infraestructura PoC, NO un Core v2 completo."
if [[ -v GITHUB_STEP_SUMMARY ]]; then
  {
    echo "## Componentes disponibles de OMEGA v2 desplegados"
    echo "- Aplicaciones: omega-v2-runner y omega-ux-preview."
    echo "- Validado: Argo Synced/Healthy, Deployment Ready y HTTP 200."
    echo "- PVC omega-datos conservado; sin reinstalar OMEGA 1.5.6."
    echo "- Pendiente: Core v2 e integracion de motores con la UI."
  } >> "$GITHUB_STEP_SUMMARY"
fi
