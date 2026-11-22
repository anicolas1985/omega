#!/usr/bin/env bash
# OMEGA v2: reconciliación GitOps idempotente. No depende del runtime legacy.
set -Eeuo pipefail
[[ "$(hostname -s)" == "ganimede" ]] || { echo "Destino distinto de Ganimede" >&2; exit 2; }
CTX=k3d-security-lab
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
k() { kubectl --context "$CTX" "$@"; }

command -v kubectl >/dev/null || exit 2
k get nodes --request-timeout=20s
k wait nodes --all --for=condition=Ready --timeout=40s
k -n argocd rollout status deployment/argocd-repo-server --timeout=120s
k get crd ciliumnetworkpolicies.cilium.io >/dev/null
k get storageclass local-path >/dev/null

# Valida que las credenciales de lectura ya estén configuradas, sin copiarlas
# desde el namespace antiguo ni revelar datos de los Secrets.
for ns in omega-system omega-exec omega-bases; do
  k create namespace "$ns" --dry-run=client -o yaml | k apply -f -
  k label namespace "$ns" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
  k kustomize "$ROOT/infra/k8s/$ns" >/dev/null
done
for ns in omega-system omega-exec; do
  k -n "$ns" get secret omega-ghcr >/dev/null || {
    echo "Falta imagePullSecret omega-ghcr en $ns; no desplegar" >&2; exit 2;
  }
done

k apply -f "$ROOT/ops/v2/argocd-applicationset-next.yaml"
for app in omega-exec omega-bases omega-system; do
  ok=no
  for _ in $(seq 1 45); do
    if k -n argocd get application "$app" >/dev/null 2>&1; then ok=yes; break; fi
    sleep 2
  done
  [[ "$ok" == yes ]] || { echo "Application $app no generada" >&2; exit 2; }
  k -n argocd patch application "$app" --type=merge \
    -p '{"operation":{"sync":{"revision":"main","prune":false}}}' >/dev/null
  ok=no
  for _ in $(seq 1 85); do
    phase="$(k -n argocd get application "$app" -o jsonpath='{.status.operationState.phase}')"
    health="$(k -n argocd get application "$app" -o jsonpath='{.status.health.status}')"
    sync="$(k -n argocd get application "$app" -o jsonpath='{.status.sync.status}')"
    [[ "$phase" == Failed || "$phase" == Error ]] && break
    if [[ "$phase" == Succeeded && "$health" == Healthy && "$sync" == Synced ]]; then
      ok=yes;break
    fi
    sleep 4
  done
  [[ "$ok" == yes ]] || { echo "Sincronización de $app fallida" >&2; exit 2; }
done
k -n omega-system rollout status deployment/omega-v2-core --timeout=300s
k -n omega-system rollout status deployment/omega-v2-worker --timeout=300s
k -n omega-exec get networkpolicy default-deny >/dev/null
k -n omega-system get svc omega-v2-core
echo "OMEGA v2 sincronizada; ningún recurso legacy modificado."
