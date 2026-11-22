#!/usr/bin/env bash
# Corte después de E2E validado. Conserva omega-datos, GHCR y backup para rollback.
set -Eeuo pipefail
[[ "$(hostname -s)" == "ganimede" ]] || exit 2
CTX=k3d-security-lab
k() { kubectl --context "$CTX" "$@"; }
k -n omega-system rollout status deployment/omega-v2-core --timeout=90s
k -n omega-system rollout status deployment/omega-v2-worker --timeout=90s
k -n omega-poc get pvc omega-datos >/dev/null
# El backup es requisito también para retirar la versión anterior.
BACKUP_DIR="$HOME/.local/share/omega-backups"
verified=no
for item in "$BACKUP_DIR"/omega-datos-pre-v2-*.tar.gz; do
  [[ -f "$item" && -f "$item.sha256" ]] || continue
  if sha256sum -c "$item.sha256" >/dev/null && gzip -t "$item"; then
    verified=yes; break
  fi
done
[[ "$verified" == yes ]] || { echo "No hay respaldo completo: legacy permanece" >&2; exit 2; }
# Se retiran las Applications antes de los Deployments para evitar recreación GitOps.
# Los finalizers se vacían: jamás ejecutar prune sobre el PVC histórico.
for app in omega-poc omega-ux-preview omega-v2-runner; do
  if k -n argocd get application "$app" >/dev/null 2>&1; then
    k -n argocd patch application "$app" --type=merge -p '{"metadata":{"finalizers":[]}}' >/dev/null
    k -n argocd delete application "$app" --wait=false
  fi
done
k -n omega-poc delete deployments omega omega-ux-preview --ignore-not-found=true --wait=true
k -n omega-poc delete services omega omega-ux-preview --ignore-not-found=true
k -n omega-poc delete serviceaccount omega-v2-worker --ignore-not-found=true
k -n omega-poc delete role omega-v2-worker --ignore-not-found=true
k -n omega-poc delete rolebinding omega-v2-worker --ignore-not-found=true
k -n omega-poc delete configmap omega-v2-motores --ignore-not-found=true
# NO borrar namespace, PVC ni credenciales asociadas al backup de rollback.
k -n omega-poc get pvc omega-datos
echo "Runtime legacy retirado: recursos históricos omega-datos preservados."
