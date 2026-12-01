#!/usr/bin/env bash
# Bootstrap verificable de Argo CD en k3d-security-lab; no toca Docker Compose ni OMEGA.
set -Eeuo pipefail

CTX="k3d-security-lab"
ARGOCD_VERSION="v3.6.2"
MANIFEST="https://raw.githubusercontent.com/argoproj/argo-cd/${ARGOCD_VERSION}/manifests/install.yaml"

if ! command -v kubectl >/dev/null 2>&1; then
  echo "ERROR: no se encuentra kubectl. No se modificó el clúster." >&2
  exit 1
fi
if ! kubectl config get-contexts -o name | grep -Fxq "$CTX"; then
  echo "ERROR: contexto $CTX ausente en kubeconfig. No se modificó el clúster." >&2
  echo "Si tenés k3d instalado, ejecutá: k3d kubeconfig merge security-lab --kubeconfig-switch-context" >&2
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
kubectl --context "$CTX" -n argocd get pods
echo
echo "Argo CD instalado en el clúster local."
echo "Interfaz: ejecutá en otra terminal:"
echo "kubectl --context $CTX -n argocd port-forward --address 127.0.0.1 svc/argocd-server 8081:443"
echo "Abrí https://127.0.0.1:8081 (certificado interno autoemitido)."
echo "Usuario inicial: admin"
echo "Clave inicial (ver solo en tu terminal):"
echo "kubectl --context $CTX -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d; echo"
echo "Cambiá la contraseña inicial y eliminá el secreto temporal luego."
