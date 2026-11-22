#!/usr/bin/env bash
# Configura Git privado y GHCR sin guardar tokens en archivos ni mostrarlos.
set -Eeuo pipefail
CTX="k3d-${OMEGA_CLUSTER:-security-lab}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
command -v kubectl >/dev/null 2>&1 || { echo 'Falta kubectl.' >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo 'Falta python3.' >&2; exit 1; }
[[ -r "$DIR/emitir-secreto.py" ]] || { echo "Falta $DIR/emitir-secreto.py" >&2; exit 1; }

kubectl --context "$CTX" -n argocd get deployment argocd-server >/dev/null || {
  echo 'Argo CD no está instalado en este contexto.' >&2
  exit 1
}
if ! kubectl --context "$CTX" get namespace omega-poc >/dev/null 2>&1; then
  kubectl --context "$CTX" create namespace omega-poc
fi

printf '%s\n' '[OMEGA PoC] Registrando Git privado...'
python3 "$DIR/emitir-secreto.py" git | kubectl --context "$CTX" apply -f -

printf '%s\n' '[OMEGA PoC] Registrando GHCR...'
python3 "$DIR/emitir-secreto.py" ghcr | kubectl --context "$CTX" apply -f -

printf '%s\n' '[OMEGA PoC] Verificando presencia de Secrets (sin mostrar su contenido)...'
kubectl --context "$CTX" -n argocd get secret omega-repositorio-privado -o name
kubectl --context "$CTX" -n omega-poc get secret omega-ghcr -o name
printf '%s\n' '[OMEGA PoC] Secrets registrados; acceso efectivo GitHub/GHCR aún por comprobar.'
