#!/usr/bin/env bash
# Smoke efímero de desa en un clúster kind desechable (runner alojado, sin behemoth ni Argo CD).
#   smoke-efimero.sh <sha256:digest>
# Despliega el overlay de desa (infra/overlays/desa/omega-desa.yaml) con el digest exacto de omega-backend, crea los
# secretos de arranque al vuelo y corre ops/omega/smoke-cleanbreak.sh (perfil `efimero`) contra ese clúster.
# Qué cambia respecto a desa y qué no cubre: docs/RUNNER_OMEGA.md. Entradas: GHCR_USER y GHCR_TOKEN (packages: read),
# DIAGNOSTICO (carpeta de diagnóstico, por defecto $RUNNER_TEMP/diagnostico-efimero). Requiere docker, kind y kubectl.
set -Eeuo pipefail
RAIZ="$(cd "$(dirname "$0")/../.." && pwd)"
DIGEST="${1:-}"
[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "smoke-efimero: digest inválido" >&2; exit 2; }
: "${GHCR_USER:?}" "${GHCR_TOKEN:?}"
DIAG="${DIAGNOSTICO:-${RUNNER_TEMP:-/tmp}/diagnostico-efimero}"
CLUSTER=omega-efimero
export KUBE_CONTEXT="kind-$CLUSTER"
SYSTEM_NS=omega-system-desa
EXEC_NS=omega-exec-desa
mkdir -p "$DIAG"
k() { kubectl --context "$KUBE_CONTEXT" "$@"; }
paso() { echo "::group::$*"; }
fin() { echo "::endgroup::"; }
SEGUIDOR=""
limpiar() { if [[ -n "$SEGUIDOR" ]]; then kill "$SEGUIDOR" 2>/dev/null || true; fi; rm -f "$DIAG/.dockerconfig.json"; }
trap limpiar EXIT

# Registro y referencias de imagen salen del overlay y de los lock del repositorio, no de variables sueltas.
REGISTRO="$(grep -m1 -A1 'name: OMEGA_REGISTRY' "$RAIZ/infra/overlays/desa/omega-desa.yaml" | sed -n 's/.*value: //p')"
[[ "$REGISTRO" =~ ^ghcr\.io/[a-z0-9._/-]+$ ]] || { echo "smoke-efimero: registro del overlay inesperado: $REGISTRO" >&2; exit 2; }
CORE_IMAGEN="$REGISTRO/omega-backend@$DIGEST"
MOTOR_IMAGEN="$(python3 - "$REGISTRO" <<'PY'
import json, sys
lock = json.load(open("omega/extended_lock.json"))
print(lock["gitleaks"].replace("omega-registry.invalid/omega", sys.argv[1], 1))
PY
)"

paso "Recursos del runner"
df -h / | tail -1; free -m | sed -n 2p; nproc
fin

paso "Acceso a las imágenes en GHCR (digest $DIGEST)"
for imagen in "$CORE_IMAGEN" "$MOTOR_IMAGEN"; do
  if ! manifiesto="$(docker manifest inspect "$imagen" 2>"$DIAG/manifest.err")"; then
    cat "$DIAG/manifest.err" >&2
    echo "::error::No se pudo leer $imagen. Si el paquete es privado: Package settings > Manage Actions access > agregar este repositorio con rol Read. O el digest no existe en GHCR." >&2
    exit 2
  fi
  python3 -c 'import json,sys
m=json.load(sys.stdin)
capas=m.get("layers")
detalle="%d capas, %d MiB comprimidas" % (len(capas), sum(c["size"] for c in capas)/1048576) if capas else "índice multiarquitectura"
print("  ok", sys.argv[1].rsplit("/", 1)[-1][:70], detalle)' "$imagen" <<< "$manifiesto"
done
fin

paso "Clúster kind"
kind create cluster --name "$CLUSTER" --config "$RAIZ/ops/omega/kind-efimero.yaml" --wait 180s
k get nodes -o wide
# Los Jobs de motores piden la StorageClass `local-path` (omega/config.py); kind trae el mismo aprovisionador como `standard`.
cat <<YAML | k apply -f -
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: local-path
provisioner: rancher.io/local-path
reclaimPolicy: Delete
volumeBindingMode: WaitForFirstConsumer
YAML
for ns in "$SYSTEM_NS" "$EXEC_NS"; do
  k create namespace "$ns"
  k label namespace "$ns" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
done
fin

paso "Secretos de arranque (generados al vuelo, no salen del runner)"
umask 077
python3 - "$GHCR_USER" <<'PY' > "$DIAG/.dockerconfig.json"
import base64, json, os, sys
auth = base64.b64encode(f"{sys.argv[1]}:{os.environ['GHCR_TOKEN']}".encode()).decode()
print(json.dumps({"auths": {"ghcr.io": {"auth": auth}}}))
PY
for ns in "$SYSTEM_NS" "$EXEC_NS"; do
  k -n "$ns" create secret generic omega-registry --type=kubernetes.io/dockerconfigjson \
    --from-file=.dockerconfigjson="$DIAG/.dockerconfig.json" >/dev/null
done
rm -f "$DIAG/.dockerconfig.json"
python3 -c 'import secrets; print(secrets.token_urlsafe(24), end="")' > "$DIAG/.admin-password"
k -n "$SYSTEM_NS" create secret generic omega-auth --from-file=admin-password="$DIAG/.admin-password" >/dev/null
rm -f "$DIAG/.admin-password"
fin

paso "Manifiestos de desa adaptados a kind"
python3 "$RAIZ/ops/omega/manifiestos-efimero.py" --digest "$DIGEST" --salida "$DIAG/omega-efimero.yaml"
k apply -f "$DIAG/omega-efimero.yaml"
fin

# Seguimiento en segundo plano: los Jobs de motores se borran al terminar y sus eventos se perderían.
( while true; do
    { date -u +%T; k get pods -A -o wide; k get events -A --sort-by=.lastTimestamp | tail -n 25
      k -n "$EXEC_NS" get pods -o name | while read -r p; do k -n "$EXEC_NS" describe "$p"; done
    } >> "$DIAG/seguimiento.log" 2>&1 || true
    sleep 20
  done ) &
SEGUIDOR=$!

paso "Espera del Core y del Worker (incluye la bajada de imágenes de GHCR)"
for d in omega-core omega-worker; do
  k -n "$SYSTEM_NS" rollout status "deployment/$d" --timeout=420s
done
k -n "$SYSTEM_NS" get pods -o wide
fin

echo "== Smoke efímero: perfil efimero, digest $DIGEST =="
KUBE_CONTEXT="$KUBE_CONTEXT" OMEGA_TARGET=desa OMEGA_SMOKE_PROFILE=efimero \
  bash "$RAIZ/ops/omega/smoke-cleanbreak.sh"
echo "smoke-efimero: aprobado para $DIGEST"
