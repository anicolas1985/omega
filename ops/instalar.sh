#!/usr/bin/env bash
# Instalación inicial completa. Argo CD se instala antes de registrar las Applications de OMEGA.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CTX="${KUBE_CONTEXT:-}"
REVISION="${OMEGA_GITOPS_REVISION:-}"

die() { echo "ERROR: $*" >&2; exit 2; }
command -v kubectl >/dev/null || die "instalá kubectl y agregá el acceso al clúster en kubeconfig."
command -v python3 >/dev/null || die "python3 es necesario para preparar credenciales sin imprimirlas."
python3 -c 'import bcrypt' 2>/dev/null || die "instalá el módulo Python bcrypt para establecer la clave inicial de Argo CD."
[[ -n "$CTX" ]] || CTX="$(kubectl config current-context 2>/dev/null || true)"
[[ -n "$CTX" ]] || die "no hay contexto Kubernetes. Definí KUBE_CONTEXT o configurá kubectl."
[[ -z "$REVISION" || "$REVISION" =~ ^[0-9a-f]{40}$ ]] || die "OMEGA_GITOPS_REVISION, si se define, debe ser el SHA completo de 40 caracteres. Sin él, Argo CD sigue main."
k() { kubectl --context "$CTX" "$@"; }

echo "Contexto de destino: $CTX"
k get --raw=/readyz >/dev/null || die "la API Kubernetes no responde en $CTX."
k wait nodes --all --for=condition=Ready --timeout=120s || die "hay nodos que no están Ready."
k get crd ciliumnetworkpolicies.cilium.io >/dev/null || die "OMEGA requiere Cilium y su CRD CiliumNetworkPolicy."
DEFAULT_SC="$(k get storageclass -o json | python3 -c 'import json,sys; print("\n".join(x["metadata"]["name"] for x in json.load(sys.stdin)["items"] if x.get("metadata",{}).get("annotations",{}).get("storageclass.kubernetes.io/is-default-class") == "true"))')"
[[ -n "$DEFAULT_SC" ]] || die "configurá una StorageClass predeterminada antes de instalar OMEGA."
DEFAULT_INGRESS="$(k get ingressclass -o json | python3 -c 'import json,sys; print("\n".join(x["metadata"]["name"] for x in json.load(sys.stdin)["items"] if x.get("metadata",{}).get("annotations",{}).get("ingressclass.kubernetes.io/is-default-class") == "true"))')"
[[ -n "$DEFAULT_INGRESS" ]] || die "configurá una IngressClass predeterminada para el acceso compartido."
if [[ -z "${OMEGA_INGRESS_NAMESPACE:-}" ]]; then
  read -r -p "Namespace del controlador de la IngressClass predeterminada: " OMEGA_INGRESS_NAMESPACE
fi
[[ -n "$OMEGA_INGRESS_NAMESPACE" ]] || die "falta el namespace del controlador Ingress."
if [[ -z "${OMEGA_TLS_CERT_FILE:-}" ]]; then read -r -p "Ruta al certificado TLS para el host compartido: " OMEGA_TLS_CERT_FILE; fi
if [[ -z "${OMEGA_TLS_KEY_FILE:-}" ]]; then read -r -p "Ruta a la clave TLS: " OMEGA_TLS_KEY_FILE; fi
[[ -r "$OMEGA_TLS_CERT_FILE" && -r "$OMEGA_TLS_KEY_FILE" ]] || die "no se pueden leer los archivos de certificado y clave TLS."

echo "1/4 Instalando y validando Argo CD"
KUBE_CONTEXT="$CTX" bash "$ROOT/ops/argocd/instalar-argocd.sh"
k -n argocd rollout status deployment/argocd-server --timeout=600s
k -n argocd rollout status deployment/argocd-repo-server --timeout=600s

if [[ -z "${OMEGA_ADMIN_PASSWORD:-}" ]]; then
  read -r -s -p "Contraseña inicial para los usuarios admin de Argo CD y OMEGA: " OMEGA_ADMIN_PASSWORD; echo
fi
[[ -n "$OMEGA_ADMIN_PASSWORD" ]] || die "la contraseña inicial no puede estar vacía."
ARGO_HASH="$(printf '%s' "$OMEGA_ADMIN_PASSWORD" | python3 -c 'import bcrypt,sys; print(bcrypt.hashpw(sys.stdin.buffer.read(), bcrypt.gensalt()).decode())')"
PASSWORD_MTIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
PATCH="$(python3 - "$ARGO_HASH" "$PASSWORD_MTIME" <<'PY'
import json,sys
print(json.dumps({"stringData": {"admin.password": sys.argv[1], "admin.passwordMtime": sys.argv[2]}}))
PY
)"
k -n argocd patch secret argocd-secret --type=merge -p "$PATCH" >/dev/null
k -n argocd delete secret argocd-initial-admin-secret --ignore-not-found >/dev/null
k -n argocd rollout restart deployment/argocd-server >/dev/null
k -n argocd rollout status deployment/argocd-server --timeout=600s

echo "2/4 Preparando acceso al registro OCI"
for ns in omega-system omega-exec; do
  k create namespace "$ns" --dry-run=client -o yaml | k apply -f - >/dev/null
done
k label namespace "$OMEGA_INGRESS_NAMESPACE" omega-ingress-access=true --overwrite >/dev/null
k -n omega-system create secret tls omega-tls --cert="$OMEGA_TLS_CERT_FILE" --key="$OMEGA_TLS_KEY_FILE" \
  --dry-run=client -o yaml | k apply -f - >/dev/null
k -n omega-system get secret omega-tls -o json | python3 -c 'import json,sys; d=json.load(sys.stdin); d["metadata"]["namespace"]="argocd"; [d["metadata"].pop(k,None) for k in ("resourceVersion","uid","creationTimestamp","managedFields")]; print(json.dumps(d))' \
  | k apply -f - >/dev/null
REGISTRY_CONFIG_FILE="${OMEGA_REGISTRY_CONFIG:-$HOME/.config/omega/registry.env}"
REGISTRY_OVERRIDE="${OMEGA_REGISTRY:-}"
PUSH_USER_OVERRIDE="${OMEGA_REGISTRY_PUSH_USER:-}"
PUSH_PASSWORD_OVERRIDE="${OMEGA_REGISTRY_PUSH_PASSWORD:-}"
if [[ -r "$REGISTRY_CONFIG_FILE" ]]; then
  # Configuración privada del servidor, creada por este instalador y leída por el runner local.
  # shellcheck source=/dev/null # archivo de configuración generado en la instalación
  source "$REGISTRY_CONFIG_FILE"
fi
OMEGA_REGISTRY="${REGISTRY_OVERRIDE:-${OMEGA_REGISTRY:-}}"
OMEGA_REGISTRY_PUSH_USER="${PUSH_USER_OVERRIDE:-${OMEGA_REGISTRY_PUSH_USER:-${REGISTRY_USER:-}}}"
OMEGA_REGISTRY_PUSH_PASSWORD="${PUSH_PASSWORD_OVERRIDE:-${OMEGA_REGISTRY_PUSH_PASSWORD:-${REGISTRY_PASSWORD:-}}}"
[[ -n "${OMEGA_REGISTRY:-}" ]] || read -r -p "Registro OCI privado (host:puerto/namespace): " OMEGA_REGISTRY
[[ "$OMEGA_REGISTRY" =~ ^[a-z0-9.-]+(:[0-9]{1,5})?(/[a-z0-9]+([._-][a-z0-9]+)*)+$ ]] || die "OMEGA_REGISTRY debe ser host:puerto/namespace, sin protocolo."

if ! k -n omega-system get secret omega-registry >/dev/null 2>&1 || ! k -n omega-exec get secret omega-registry >/dev/null 2>&1; then
  [[ -n "${OMEGA_REGISTRY_READ_USER:-}" ]] || read -r -p "Usuario de solo lectura del registro OCI: " OMEGA_REGISTRY_READ_USER
  if [[ -z "${OMEGA_REGISTRY_READ_PASSWORD:-}" ]]; then
    read -r -s -p "Clave/token de solo lectura del registro OCI: " OMEGA_REGISTRY_READ_PASSWORD; echo
  fi
  [[ -n "$OMEGA_REGISTRY_READ_USER" && -n "$OMEGA_REGISTRY_READ_PASSWORD" ]] || die "faltan credenciales de lectura del registro OCI."
  cred_tmp="$(mktemp)"
  trap '[[ -z "${cred_tmp:-}" ]] || { : > "$cred_tmp"; rm -f "$cred_tmp"; }' EXIT
  OMEGA_REGISTRY="$OMEGA_REGISTRY" OMEGA_REGISTRY_READ_USER="$OMEGA_REGISTRY_READ_USER" OMEGA_REGISTRY_READ_PASSWORD="$OMEGA_REGISTRY_READ_PASSWORD" python3 - "$cred_tmp" <<'PY'
import base64, json, os, pathlib, sys
auth = base64.b64encode(f"{os.environ['OMEGA_REGISTRY_READ_USER']}:{os.environ['OMEGA_REGISTRY_READ_PASSWORD']}".encode()).decode()
host = os.environ["OMEGA_REGISTRY"].split("/", 1)[0]
pathlib.Path(sys.argv[1]).write_text(json.dumps({"auths": {host: {"auth": auth}}}))
PY
  for ns in omega-system omega-exec; do
    k -n "$ns" create secret generic omega-registry \
      --type=kubernetes.io/dockerconfigjson \
      --from-file=.dockerconfigjson="$cred_tmp" \
      --dry-run=client -o yaml | k apply -f - >/dev/null
  done
  : > "$cred_tmp"; rm -f "$cred_tmp"; cred_tmp=""
fi

# GitHub Actions corre el build en este host. Sus credenciales no hacen falta en GitHub:
# se guardan fuera del checkout para el runner local, mientras Kubernetes usa su cuenta de solo lectura.
if [[ -z "${OMEGA_REGISTRY_PUSH_USER:-}" ]]; then
  read -r -p "Usuario de publicación del runner OMEGA: " OMEGA_REGISTRY_PUSH_USER
fi
if [[ -z "${OMEGA_REGISTRY_PUSH_PASSWORD:-}" ]]; then
  read -r -s -p "Clave/token de publicación del runner OMEGA: " OMEGA_REGISTRY_PUSH_PASSWORD; echo
fi
[[ -n "$OMEGA_REGISTRY_PUSH_USER" && -n "$OMEGA_REGISTRY_PUSH_PASSWORD" ]] || die "faltan credenciales de publicación del registro OCI."
[[ "$OMEGA_REGISTRY_PUSH_USER" != "${OMEGA_REGISTRY_READ_USER:-}" ]] || die "usá usuarios distintos para lectura y publicación."
config_dir="$(dirname "$REGISTRY_CONFIG_FILE")"
mkdir -p "$config_dir"; chmod 700 "$config_dir"
config_tmp="$(mktemp "$config_dir/.registry.env.XXXXXX")"
{
  printf 'OMEGA_REGISTRY=%q\n' "$OMEGA_REGISTRY"
  printf 'REGISTRY_USER=%q\n' "$OMEGA_REGISTRY_PUSH_USER"
  printf 'REGISTRY_PASSWORD=%q\n' "$OMEGA_REGISTRY_PUSH_PASSWORD"
} > "$config_tmp"
chmod 600 "$config_tmp"
mv -f "$config_tmp" "$REGISTRY_CONFIG_FILE"
echo "Configuración local del runner guardada en $REGISTRY_CONFIG_FILE (modo 0600)."
unset OMEGA_REGISTRY_READ_PASSWORD OMEGA_REGISTRY_PUSH_PASSWORD REGISTRY_PASSWORD

echo "3/4 Registrando la raíz GitOps"
k apply -f "$ROOT/ops/argocd/root.yaml"
for _ in $(seq 1 90); do
  k -n argocd get application omega-root >/dev/null 2>&1 && break
  sleep 2
done
k -n argocd get application omega-root >/dev/null || die "Argo CD no creó omega-root."

echo "4/4 Sincronizando OMEGA desde Argo CD"
KUBE_CONTEXT="$CTX" OMEGA_INITIAL_ADMIN_PASSWORD="$OMEGA_ADMIN_PASSWORD" \
  "$ROOT/ops/omega/bootstrap-cleanbreak.sh" "$REVISION"
unset OMEGA_ADMIN_PASSWORD ARGO_HASH PATCH
echo "Instalación completa. OMEGA quedó desplegada y reconciliada mediante Argo CD."
