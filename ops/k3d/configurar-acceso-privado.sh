#!/usr/bin/env bash
# Registra Git privado y acceso a GHCR sin pegar tokens en la conversación.
# Las credenciales se solicitan mediante getpass() y no se imprimen en stdout.
set -Eeuo pipefail
CTX="k3d-security-lab"
if ! command -v kubectl >/dev/null 2>&1; then
  echo "Falta kubectl." >&2
  exit 1
fi
if ! kubectl --context "$CTX" get --raw=/readyz >/dev/null; then
  echo "El contexto Kubernetes $CTX no responde." >&2
  exit 1
fi
if ! kubectl --context "$CTX" -n argocd get deployment argocd-server >/dev/null 2>&1; then
  echo "Instalá Argo CD primero. Falta deployment/argocd-server en argocd." >&2
  exit 1
fi
if ! kubectl --context "$CTX" get namespace omega-poc >/dev/null 2>&1; then
  kubectl --context "$CTX" create namespace omega-poc
fi

# Cada proceso Python abre /dev/tty para solicitar el secreto, y emite a kubectl
# un manifiesto JSON por stdin. No se crea un archivo temporal con credenciales.
python3 - <<'PY' | kubectl --context "$CTX" apply -f -
import getpass
import json
import sys

if not sys.stdin.isatty() and not sys.stderr.isatty():
    # getpass lee /dev/tty aunque stdin sea heredoc.
    pass
with open("/dev/tty", "r+") as tty:
    tty.write("Usuario GitHub con acceso a anicolas1985/omega [anicolas1985]: ")
    tty.flush()
    usuario = tty.readline().strip() or "anicolas1985"
token = getpass.getpass("Token GitHub para Argo CD (lectura del repositorio privado): ")
if not token.strip():
    raise SystemExit("El token es obligatorio.")
secret = {
    "apiVersion": "v1",
    "kind": "Secret",
    "metadata": {
        "namespace": "argocd",
        "name": "omega-repositorio-privado",
        "labels": {"argocd.argoproj.io/secret-type": "repository"},
    },
    "type": "Opaque",
    "stringData": {
        "type": "git",
        "url": "https://github.com/anicolas1985/omega.git",
        "username": usuario,
        "password": token,
    },
}
print(json.dumps(secret, ensure_ascii=False))
PY

python3 - <<'PY' | kubectl --context "$CTX" apply -f -
import base64
import getpass
import json

with open("/dev/tty", "r+") as tty:
    tty.write("Usuario GitHub para GHCR [anicolas1985]: ")
    tty.flush()
    usuario = tty.readline().strip() or "anicolas1985"
token = getpass.getpass("Token GHCR (PAT classic con read:packages para paquete privado): ")
if not token.strip():
    raise SystemExit("El token es obligatorio.")
auth = base64.b64encode((usuario + ":" + token).encode()).decode()
secret = {
    "apiVersion": "v1",
    "kind": "Secret",
    "metadata": {"namespace": "omega-poc", "name": "omega-ghcr"},
    "type": "kubernetes.io/dockerconfigjson",
    "stringData": {
        ".dockerconfigjson": json.dumps({"auths": {"ghcr.io": {"auth": auth}}}),
    },
}
print(json.dumps(secret, ensure_ascii=False))
PY
echo
echo "Credenciales registradas. No se han desplegado Pods de OMEGA."
echo "Los tokens se guardan como Secrets de Kubernetes; revisar seguridad de almacenamiento del clúster."
