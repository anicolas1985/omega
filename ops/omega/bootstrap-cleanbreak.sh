#!/usr/bin/env bash
# OMEGA: reconciliación GitOps idempotente. No depende del runtime legacy.
set -Eeuo pipefail
REVISION="${1:-}"
# Argo CD sigue siempre la última versión de main. El SHA es opcional: si se da, se espera esa revisión aplicada.
[[ -z "$REVISION" || "$REVISION" =~ ^[0-9a-f]{40}$ ]] || { echo "El SHA, si se indica, debe tener 40 caracteres" >&2; exit 2; }
CTX=${KUBE_CONTEXT:-$(kubectl config current-context)}
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
k() { kubectl --context "$CTX" "$@"; }

command -v kubectl >/dev/null || exit 2
k get nodes --request-timeout=20s
k wait nodes --all --for=condition=Ready --timeout=40s
k -n argocd rollout status deployment/argocd-repo-server --timeout=120s
k get crd ciliumnetworkpolicies.cilium.io >/dev/null
k get storageclass >/dev/null

# Valida que las credenciales de lectura ya estén configuradas, sin copiarlas
# desde el namespace antiguo ni revelar datos de los Secrets.
for ns in omega-system omega-exec omega-bases; do
  k create namespace "$ns" --dry-run=client -o yaml | k apply -f -
  k label namespace "$ns" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
  k kustomize "$ROOT/infra/k8s/$ns" >/dev/null
done
for ns in omega-system omega-exec; do
  k -n "$ns" get secret omega-registry >/dev/null || {
    echo "Falta imagePullSecret omega-registry en $ns; no desplegar" >&2; exit 2;
  }
done

# Identidad local: contraseña inicial de admin generada una sola vez, nunca impresa ni subida a Git.
AUTH_DIR="$HOME/.local/share/omega-auth"
if ! k -n omega-system get secret omega-auth >/dev/null 2>&1; then
  ( umask 077
    mkdir -p "$AUTH_DIR"
    if [[ -n "${OMEGA_INITIAL_ADMIN_PASSWORD:-}" ]]; then
      printf '%s' "$OMEGA_INITIAL_ADMIN_PASSWORD" > "$AUTH_DIR/admin-password"
    else
      [[ -s "$AUTH_DIR/admin-password" ]] || python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$AUTH_DIR/admin-password"
    fi )
  k -n omega-system create secret generic omega-auth \
    --from-file=admin-password="$AUTH_DIR/admin-password" >/dev/null
  echo "Secret omega-auth creado; contraseña inicial en $AUTH_DIR/admin-password (solo lectura del usuario)"
fi
[[ -s "$AUTH_DIR/admin-password" ]] || { echo "Falta $AUTH_DIR/admin-password para los smokes autenticados" >&2; exit 2; }

# El objetivo automático de Argo CD es main (targetRevision fijo en el ApplicationSet).
k apply -f "$ROOT/ops/omega/argocd-applicationset.yaml"
for app in omega-exec omega-bases omega-system; do
  ok=no
  for _ in $(seq 1 45); do
    if k -n argocd get application "$app" >/dev/null 2>&1; then ok=yes; break; fi
    sleep 2
  done
  [[ "$ok" == yes ]] || { echo "Application $app no generada" >&2; exit 2; }
  ok=no
  for _ in $(seq 1 85); do
    status="$(k -n argocd get application "$app" -o jsonpath='{.spec.source.targetRevision}{"|"}{.status.sync.revision}{"|"}{.status.sync.status}{"|"}{.status.health.status}{"|"}{.status.operationState.phase}{"|"}{.status.operationState.syncResult.revision}')"
    IFS='|' read -r target applied sync health phase attempted <<< "$status"
    if [[ "$target" == main && ( -z "$REVISION" || "$applied" == "$REVISION" ) && -n "$applied" && "$health" == Healthy && "$sync" == Synced && "$phase" != Running && "$phase" != Terminating ]]; then
      ok=yes; break
    fi
    if [[ "$target" == main && ( -z "$REVISION" || "$attempted" == "$REVISION" ) && ( "$phase" == Failed || "$phase" == Error ) ]]; then
      break
    fi
    sleep 4
  done
  if [[ "$ok" != yes ]]; then
    echo "Sincronización de $app fallida (esperada=${REVISION:-main}, objetivo=$target, comparada=$applied, fase=$phase, salud=$health, sync=$sync)" >&2
    k -n argocd get application "$app" -o jsonpath='{range .status.operationState.syncResult.resources[?(@.status=="SyncFailed")]}{.kind}{"/"}{.name}{"\n"}{end}' >&2
    if [[ "$app" == omega-exec ]]; then
      k apply --dry-run=server -f "$ROOT/infra/k8s/omega-exec/job-admission.yaml" >&2
    fi
    exit 2
  fi
done
k -n omega-system rollout status deployment/omega-v2-core --timeout=300s
k -n omega-system rollout status deployment/omega-v2-worker --timeout=300s
k -n omega-exec get networkpolicy default-deny >/dev/null
k -n omega-system get svc omega-v2-core
echo "OMEGA sincronizada; ningún recurso legacy modificado."
