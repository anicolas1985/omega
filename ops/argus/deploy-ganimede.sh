#!/usr/bin/env bash
# Despliegue ARGUS en Ganimede, usando k3d/Argo CD existentes.
# No toca namespaces, deployments ni volúmenes de OMEGA.
set -Eeuo pipefail
umask 077

IMAGE="${1:-}"
[[ "$IMAGE" =~ ^ghcr\.io/anicolas1985/argus@sha256:[0-9a-f]{64}$ ]] || { echo "Referencia de imagen inválida" >&2; exit 2; }
[[ "$(hostname -s)" == "ganimede" ]] || { echo "Runner no está en Ganimede" >&2; exit 2; }

CTX=k3d-security-lab
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
k() { kubectl --context "$CTX" "$@"; }
for cmd in kubectl k3d docker python3 curl base64; do command -v "$cmd" >/dev/null || { echo "Falta $cmd en Ganimede" >&2; exit 2; }; done
[[ -f "$ROOT/ops/argus/argocd-app.yaml" ]] || exit 2
grep -Fq "image: $IMAGE" "$ROOT/infra/k8s/argus-system/deployment.yaml" || {
  echo "El digest del manifest no coincide con la imagen publicada" >&2; exit 2;
}

# Confirmar clúster, Kubernetes y Argo CD antes de modificar nada.
k get nodes --request-timeout=20s >/dev/null
k wait nodes --all --for=condition=Ready --timeout=60s >/dev/null
k -n argocd rollout status deployment/argocd-repo-server --timeout=120s >/dev/null
k get crd ciliumnetworkpolicies.cilium.io >/dev/null
k get storageclass local-path >/dev/null
k -n omega-system get deployment omega-v2-core >/dev/null
k kustomize "$ROOT/infra/k8s/argus-system" >/dev/null

# Asegurar que el namespace existente, si existe, sea exclusivo de ARGUS.
if k get namespace argus-system >/dev/null 2>&1; then
  OWNER="$(k get namespace argus-system -o jsonpath='{.metadata.labels.app\.kubernetes\.io/part-of}')"
  [[ "$OWNER" == argus ]] || { echo "Namespace argus-system preexistente sin ownership ARGUS" >&2; exit 2; }
else
  k apply -f "$ROOT/infra/k8s/argus-system/namespace.yaml" >/dev/null
fi
k label namespace argus-system pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null

# Tokens exclusivos ARGUS generados localmente y persistidos SOLO en Ganimede.
DIR="$HOME/.local/share/argus-auth"
if ! k -n argus-system get secret argus-auth >/dev/null 2>&1; then
  install -d -m 0700 "$DIR"
  ARGUS_AUTH_DIR="$DIR" python3 - <<'PY'
import os, pathlib, secrets
folder = pathlib.Path(os.environ["ARGUS_AUTH_DIR"])
for key in ("admin-token", "viewer-token"):
    path = folder / key
    if not path.exists():
        path.write_text(secrets.token_urlsafe(48), encoding="ascii")
        path.chmod(0o600)
PY
  k -n argus-system create secret generic argus-auth \
    --from-file=admin-token="$DIR/admin-token" \
    --from-file=viewer-token="$DIR/viewer-token" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
fi

# Precargar la referencia canónica en CRI y verificarla en cada nodo.
NODES="$(k get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')"
[[ -n "$NODES" ]] || exit 2
for node in $NODES; do
  printf '%s\n' "$GITHUB_ACTOR:$TOKEN" | docker exec -i "$node" sh -ec '
    IFS= read -r auth
    export PATH="/var/lib/rancher/k3s/data/current/bin:$PATH"
    if command -v crictl >/dev/null; then
      crictl --runtime-endpoint unix:///run/k3s/containerd/containerd.sock pull --creds "$auth" "$1" >/dev/null
      crictl --runtime-endpoint unix:///run/k3s/containerd/containerd.sock inspecti "$1"
    else
      ctr --address /run/k3s/containerd/containerd.sock --namespace k8s.io images pull --user "$auth" "$1" >&2
      ctr --address /run/k3s/containerd/containerd.sock --namespace k8s.io images ls -q | grep -Fx "$1" >/dev/null
      exit 0
    fi
  ' sh "$IMAGE" > /dev/null
done

# Registrar solo ARGUS, fijando el commit GitOps exacto que contiene la imagen publicada.
# Así evitamos sincronizar una revisión en caché mientras main recibe otros commits.
[[ "${ARGUS_GITOPS_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || { echo "Falta commit GitOps exacto" >&2; exit 2; }
k apply -f "$ROOT/ops/argus/argocd-app.yaml" >/dev/null
k -n argocd patch application argus --type=merge \
  -p "{\"spec\":{\"source\":{\"targetRevision\":\"$ARGUS_GITOPS_SHA\"}}}" >/dev/null
k -n argocd annotate application argus argocd.argoproj.io/refresh=hard --overwrite >/dev/null
k -n argocd patch application argus --type=merge \
  -p "{\"operation\":{\"sync\":{\"revision\":\"$ARGUS_GITOPS_SHA\",\"prune\":false}}}" >/dev/null

READY=no
for _ in $(seq 1 75); do
  PHASE="$(k -n argocd get application argus -o jsonpath='{.status.operationState.phase}' 2>/dev/null || true)"
  HEALTH="$(k -n argocd get application argus -o jsonpath='{.status.health.status}' 2>/dev/null || true)"
  SYNC="$(k -n argocd get application argus -o jsonpath='{.status.sync.status}' 2>/dev/null || true)"
  REVISION="$(k -n argocd get application argus -o jsonpath='{.status.sync.revision}' 2>/dev/null || true)"
  [[ "$PHASE" == Failed || "$PHASE" == Error ]] && break
  # No tratar un Pod anterior, con imagen vieja, como fallo del release nuevo.
  ACTIVE_IMAGE="$(k -n argus-system get deployment argus-core -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null || true)"
  POD_IMAGE="$(k -n argus-system get pods -l app=argus-core -o jsonpath='{.items[0].spec.containers[0].image}' 2>/dev/null || true)"
  if [[ "$ACTIVE_IMAGE" == "$IMAGE" && "$POD_IMAGE" == "$IMAGE" ]]; then
    IMAGE_ERR="$(k -n argus-system get pods -l app=argus-core -o jsonpath='{.items[0].status.containerStatuses[0].state.waiting.reason}' 2>/dev/null || true)"
    [[ "$IMAGE_ERR" == ErrImageNeverPull || "$IMAGE_ERR" == ImagePullBackOff || "$IMAGE_ERR" == InvalidImageName ]] && { echo "ARGUS: falla de imagen local $IMAGE_ERR" >&2; break; }
  fi
  if [[ "$PHASE" == Succeeded && "$SYNC" == Synced && "$HEALTH" == Healthy && "$REVISION" == "$ARGUS_GITOPS_SHA" ]]; then
    READY=yes; break
  fi
  sleep 4
done
if [[ "$READY" != yes ]]; then
  k -n argocd get application argus -o wide || true
  k -n argus-system get pods,pvc || true
  echo "ARGUS no quedó Synced/Healthy" >&2
  exit 2
fi
k -n argus-system rollout status deployment/argus-core --timeout=180s >/dev/null
[[ "$(k -n argus-system get deploy argus-core -o jsonpath='{.spec.template.spec.containers[0].image}')" == "$IMAGE" ]] || exit 2
k -n argus-system get networkpolicy default-deny >/dev/null
k -n argus-system get persistentvolumeclaim argus-state >/dev/null
test "$(k -n argus-system get deploy argus-core -o jsonpath='{.status.readyReplicas}')" = 1

# Validación HTTP desde port-forward temporal en loopback. Nunca publicar API fuera del host.
LOG="$(mktemp)"
k -n argus-system port-forward --address 127.0.0.1 svc/argus-core 18982:18082 >"$LOG" 2>&1 &
PID=$!
trap 'kill "$PID" 2>/dev/null || true; rm -f "$LOG"' EXIT
BASE=http://127.0.0.1:18982
UP=no
for _ in $(seq 1 25); do
  if curl --noproxy '*' -fsS --max-time 3 "$BASE/healthz" >/dev/null 2>&1; then UP=yes; break; fi
  sleep 2
done
[[ "$UP" == yes ]] || { echo "ARGUS sin healthz en port-forward"; cat "$LOG" >&2; exit 2; }
curl --noproxy '*' -fsS "$BASE/" \
  | python3 -c 'import sys; h=sys.stdin.read(); assert "Panel de supervisión y control" in h'
curl --noproxy '*' -fsS "$BASE/ui/app.js" \
  | python3 -c 'import sys; h=sys.stdin.read(); assert "saveObservation" in h and "/api/v1/session" in h'
curl --noproxy '*' -fsS "$BASE/ui/styles.css" \
  | python3 -c 'import sys; h=sys.stdin.read(); assert ".app-shell" in h'
VIEW="$(k -n argus-system get secret argus-auth -o jsonpath='{.data.viewer-token}' | base64 --decode)"
ADMIN="$(k -n argus-system get secret argus-auth -o jsonpath='{.data.admin-token}' | base64 --decode)"
curl --noproxy '*' -fsS -H "Authorization: Bearer $VIEW" "$BASE/api/v1/session" \
  | python3 -c 'import json,sys; v=json.load(sys.stdin);assert v["role"]=="viewer" and not v["can_create_observations"]'
test "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' "$BASE/api/v1/cases")" = 401
test "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $VIEW" "$BASE/api/v1/audit")" = 403
curl --noproxy '*' -fsS -H "Authorization: Bearer $VIEW" "$BASE/api/v1/cases" \
  | python3 -c 'import json,sys;v=json.load(sys.stdin);assert len(v["cases"])==5'
curl --noproxy '*' -fsS -H "Authorization: Bearer $ADMIN" "$BASE/api/v1/audit" \
  | python3 -c 'import json,sys;assert "events" in json.load(sys.stdin)'
# Verificación real: Control Health automático, solo lectura, sobre namespaces de laboratorio autorizados.
k -n argus-system rollout status deployment/argus-executor --timeout=180s >/dev/null
k -n argus-exec get serviceaccount argus-collector >/dev/null
AUTH=(-H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json')
curl --noproxy '*' -fsS "${AUTH[@]}" "$BASE/api/v1/setup-profiles" | python3 -c 'import sys,json
fields=json.load(sys.stdin)["fields"]
assert set(fields)=={"openscap","tls","acme","podman","docker-bench","akamai","entra"}
print("Fichas configurables verificadas:", ", ".join(sorted(fields)))'
IDS=()
for ns in argus-system argus-exec omega-system omega-exec; do
  IDS+=("$(curl --noproxy '*' -fsS "${AUTH[@]}" -X POST "$BASE/api/v1/assets" -d "{\"name\":\"$ns\"}" \
    | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')")
done
due="$(date -u -d '+35 seconds' +%FT%TZ)"
EXE="$(curl --noproxy '*' -fsS "${AUTH[@]}" -X POST "$BASE/api/v1/executions" \
  -d "{\"tool\":\"k8s-control-health\",\"due\":\"$due\",\"assets\":[$(IFS=,; echo "${IDS[*]}")]}" \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')"
curl --noproxy '*' -fsS "${AUTH[@]}" "$BASE/api/v1/functions" | python3 -c 'import sys,json
rows=json.load(sys.stdin)["items"];assert len(rows)==2 and all(r["service_account"]=="argus-collector" and r["uid"]==12002 for r in rows)'
due="$(date -u -d '+8 seconds' +%FT%TZ)"
curl --noproxy '*' -fsS "${AUTH[@]}" -X POST "$BASE/api/v1/reschedule" -d "{\"id\":\"$EXE\",\"due\":\"$due\"}" >/dev/null
echo "ARGUS: ejecución $EXE sobre ${#IDS[@]} namespaces autorizados"
STATE=queued
for _ in $(seq 1 60); do
  STATE="$(curl --noproxy '*' -fsS -H "Authorization: Bearer $VIEW" "$BASE/api/v1/executions/$EXE" \
    | python3 -c 'import json,sys;print(json.load(sys.stdin)["state"])')"
  [[ "$STATE" == succeeded || "$STATE" == partial || "$STATE" == failed || "$STATE" == timed_out ]] && break
  sleep 5
done
[[ "$STATE" == succeeded ]] || {
  echo "ARGUS: la verificación real terminó en $STATE" >&2
  curl --noproxy '*' -fsS -H "Authorization: Bearer $VIEW" "$BASE/api/v1/executions/$EXE" \
    | python3 -c 'import json,sys; print("Motivo:", json.load(sys.stdin).get("note"))' >&2 || true
  k -n argus-exec get events --sort-by=.lastTimestamp | tail -15 || true
  k -n argus-exec get jobs,pods || true
  k -n argus-system logs deployment/argus-executor --tail=40 || true
  exit 2; }
curl --noproxy '*' -fsS -H "Authorization: Bearer $VIEW" "$BASE/api/v1/executions/$EXE" | python3 -c '
import json,sys
v=json.load(sys.stdin); obs=v["observations"]
assert len(obs)==40 and v["evidence_sha256"], (len(obs), v.get("evidence_sha256"))
dev=[o for o in obs if o["status"]=="deviation"]
print("ARGUS Control Health real: %d controles, %d conformes, %d desviaciones, evidencia sha256 %s" % (
  len(obs), sum(o["status"]=="ok" for o in obs), len(dev), v["evidence_sha256"][:16]))
for o in dev: print("  desviación:", o["asset"], o["control_id"], "->", o["observed"][:120])'
# Prueba del mismo recorrido que usa el panel, con el namespace del propio producto.
KID="$(curl --noproxy '*' -fsS "${AUTH[@]}" -X POST "$BASE/api/v1/executions" \
  -d "{\"tool\":\"kubescape\",\"assets\":[${IDS[0]}]}" | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')"
for _ in $(seq 1 100); do
  KRESULT="$(curl --noproxy '*' -fsS -H "Authorization: Bearer $VIEW" "$BASE/api/v1/executions/$KID")"
  KSTATE="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["state"])' <<< "$KRESULT")"
  case "$KSTATE" in succeeded|failed|partial|timed_out) break ;; esac
  sleep 3
done
python3 -c 'import json,sys
v=json.load(sys.stdin)
assert v["state"]=="succeeded", (v["state"], v["note"])
assert v["evidence_sha256"] and any(o["status"] in ("ok","deviation") for o in v["observations"])
print("Kubescape verificado:",v["id"], v["scope"],len(v["observations"]),"controles",v["evidence_sha256"])' <<< "$KRESULT"
unset ADMIN VIEW

# Verificar la restauración fuera del PVC activo antes de publicar el respaldo.
backup_dir="$HOME/.local/share/argus-backups"
install -d -m 0700 "$backup_dir"
(
  set -Eeuo pipefail
  stage="$(mktemp -d "$backup_dir/.stage-XXXXXXXX")"
  trap 'rm -rf -- "$stage"' EXIT
  k -n argus-system exec -i deploy/argus-core -- python3 - snapshot /data/argus.sqlite \
    < "$ROOT/ops/argus/respaldo.py" > "$stage/argus.tar.gz"
  python3 "$ROOT/ops/argus/respaldo.py" restore "$stage/argus.tar.gz" "$stage/restored"
  mv -f "$stage/argus.tar.gz" "$backup_dir/ultimo-verificado.tar.gz"
)

# Acceso permanente exclusivo sobre el loopback de Ganimede.
if systemctl --user show-environment >/dev/null 2>&1; then
  UNITDIR="$HOME/.config/systemd/user"
  install -d -m 0700 "$UNITDIR"
  KUBECTL_BIN="$(command -v kubectl)"
  CONFIG="${KUBECONFIG:-$HOME/.kube/config}"
  cat >"$UNITDIR/argus-core-port-forward.service" <<EOF
[Unit]
Description=ARGUS Core - acceso local Ganimede
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
Environment="KUBECONFIG=$CONFIG"
ExecStart=$KUBECTL_BIN --context $CTX -n argus-system port-forward --address 127.0.0.1 svc/argus-core 8083:18082
Restart=always
RestartSec=5
[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload
  systemctl --user enable argus-core-port-forward.service >/dev/null
  systemctl --user restart argus-core-port-forward.service
  for _ in $(seq 1 15); do
    if curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:8083/healthz >/dev/null 2>&1; then break; fi
    sleep 2
  done
  curl --noproxy '*' -fsS --max-time 4 http://127.0.0.1:8083/healthz >/dev/null || {
    echo "Core Ready, pero port-forward persistente no disponible" >&2; exit 2;
  }
  echo "ARGUS: Argo Synced/Healthy, Core Ready, Panel HTML/JS y API validados en 127.0.0.1:8083."
else
  echo "ARGUS: Argo Synced/Healthy y API validada, sin systemd --user; acceso por port-forward manual."
fi

echo "OMEGA permanece en omega-system; no fue actualizado."
