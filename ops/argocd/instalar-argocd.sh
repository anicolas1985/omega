#!/usr/bin/env bash
# Instala Argo CD en el contexto Kubernetes seleccionado.
set -Eeuo pipefail

if ! command -v kubectl >/dev/null 2>&1; then
  echo "ERROR: falta kubectl." >&2
  exit 1
fi
CTX="${KUBE_CONTEXT:-$(kubectl config current-context)}"
ARGOCD_VERSION="v3.6.2"
MANIFEST="https://raw.githubusercontent.com/argoproj/argo-cd/${ARGOCD_VERSION}/manifests/install.yaml"

if ! grep -Fxq "$CTX" <<<"$(kubectl config get-contexts -o name)"; then
  echo "ERROR: contexto $CTX ausente en kubeconfig. No se modificó el clúster." >&2
  exit 1
fi
if ! kubectl --context "$CTX" get --raw=/readyz >/dev/null; then
  echo "ERROR: API Kubernetes de $CTX no disponible." >&2
  exit 1
fi

echo "Destino confirmado: $CTX"
kubectl --context "$CTX" get nodes -o wide
echo
echo "Estado de recursos del clúster:"
kubectl --context "$CTX" get pods -A --no-headers | head -n 40 || true

if kubectl --context "$CTX" -n argocd get deployment argocd-server >/dev/null 2>&1; then
  echo "Argo CD ya tiene un servidor instalado: no se modifica ni se actualiza."
  kubectl --context "$CTX" apply -f "$(dirname "$0")/apps/argocd-cmd-params-cm.yaml"
  kubectl --context "$CTX" -n argocd rollout restart deployment/argocd-server
  kubectl --context "$CTX" -n argocd rollout status deployment/argocd-server --timeout=600s
  kubectl --context "$CTX" -n argocd get pods
  exit 0
fi

if kubectl --context "$CTX" get namespace argocd >/dev/null 2>&1; then
  if [ -n "$(kubectl --context "$CTX" -n argocd get all --no-headers 2>/dev/null)" ]; then
    echo "ERROR: namespace argocd ya contiene recursos; revisar antes de continuar." >&2
    exit 1
  fi
else
  kubectl --context "$CTX" create namespace argocd
fi

echo "Instalando Argo CD ${ARGOCD_VERSION} (manifiesto oficial fijado por versión)..."
kubectl --context "$CTX" apply --server-side --force-conflicts -n argocd -f "$MANIFEST"
echo "Esperando disponibilidad del servidor y del repositorio..."
kubectl --context "$CTX" -n argocd rollout status deployment/argocd-server --timeout=600s
kubectl --context "$CTX" -n argocd patch deployment argocd-repo-server --type=strategic --patch-file "$(dirname "$0")/argocd-repo-server-ephemeral.yaml"
kubectl --context "$CTX" -n argocd rollout status deployment/argocd-repo-server --timeout=600s
kubectl --context "$CTX" apply -f "$(dirname "$0")/apps/argocd-cmd-params-cm.yaml"
kubectl --context "$CTX" -n argocd rollout restart deployment/argocd-server
kubectl --context "$CTX" -n argocd rollout status deployment/argocd-server --timeout=600s
kubectl --context "$CTX" -n argocd get pods
echo
echo "Argo CD instalado en el contexto $CTX."
echo "Interfaz: /argo en el host y puerto publicados por la IngressClass predeterminada."
echo "Usuario inicial: admin"
echo "Clave inicial (ver solo en tu terminal):"
echo "kubectl --context $CTX -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d; echo"
echo "Cambiá la contraseña inicial y eliminá el secreto temporal luego."
