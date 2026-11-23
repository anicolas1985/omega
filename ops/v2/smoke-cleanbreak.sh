#!/usr/bin/env bash
# Smoke E2E sin permisos adicionales ni publicación pública.
set -Eeuo pipefail
CTX=k3d-security-lab
[[ "$(hostname -s)" == "ganimede" ]] || exit 2
k() { kubectl --context "$CTX" "$@"; }
k -n omega-system rollout status deployment/omega-v2-core --timeout=120s
k -n omega-system rollout status deployment/omega-v2-worker --timeout=120s
# El smoke corre desde el host mediante un port-forward temporal, no atraviesa Internet.
LOCAL_PORT=18182
k -n omega-system port-forward --address 127.0.0.1 svc/omega-v2-core "$LOCAL_PORT:8080" > /tmp/omega-v2-smoke-forward.log 2>&1 &
PFPID=$!
trap 'kill "$PFPID" 2>/dev/null || true' EXIT
for _ in $(seq 1 20); do
  if curl --noproxy '*' -fsS "http://127.0.0.1:$LOCAL_PORT/salud" >/dev/null 2>&1; then break; fi
  sleep 2
done
BASE="http://127.0.0.1:$LOCAL_PORT"
curl --noproxy '*' -fsS "$BASE/v2" | grep -q 'catalog-form'
curl --noproxy '*' -fsS "$BASE/v2" | grep -q 'architecture-canvas'
curl --noproxy '*' -fsS "$BASE/api/catalog" | python3 -c 'import json,sys; assert isinstance(json.load(sys.stdin)["nodes"], list)'
curl --noproxy '*' -fsS "$BASE/api/version" | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["major"] == 2 and v["release"] != "development"'
EID="$(curl --noproxy '*' -fsS -X POST "$BASE/api/evaluations" \
  -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' \
  -d '{"input_id":"demo","priority":"normal"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')"
echo "Smoke OMEGA v2: evaluación $EID"
ENGINES="$(curl --noproxy '*' -fsS "$BASE/api/version" | python3 -c 'import json,sys;print(" ".join(json.load(sys.stdin)["engines"]))')"
EXPECTED="$(wc -w <<< "$ENGINES" | tr -d ' ')"
[[ "$EXPECTED" -ge 2 ]] || { echo "El Core no publica motores habilitados" >&2; exit 2; }
echo "Motores esperados ($EXPECTED): $ENGINES"
PASSED=no
for _ in $(seq 1 180); do
  DETAIL="$(curl --noproxy '*' -fsS "$BASE/api/evaluations/$EID")"
  RESULT="$(printf '%s' "$DETAIL" | python3 -c 'import json,sys;v=json.load(sys.stdin);print(v["state"]+"|"+str(len(v["artifacts"])))')"
  echo "Estado: $RESULT"
  if [[ "$RESULT" == "succeeded|$EXPECTED" ]]; then
    for engine in $ENGINES; do
      curl --noproxy '*' -fsS "$BASE/api/evaluations/$EID/artifacts/$engine" >/dev/null
    done
    echo "OMEGA v2: E2E aprobado, $EXPECTED artefactos recuperados ($ENGINES)"
    PASSED=yes
    break
  fi
  case "$RESULT" in failed\|*|cancelled\|*|timed_out\|*|partial\|*|blocked\|*)
    echo "E2E falló: $DETAIL" >&2
    k -n omega-system logs deployment/omega-v2-worker --tail=70 || true
    exit 2 ;;
  esac
  sleep 5
done
[[ "$PASSED" == yes ]] || { echo "E2E agotó espera sin los $EXPECTED artefactos" >&2; exit 2; }

echo "== Prueba de aislamiento real de egress en omega-exec =="
CORE_IP="$(k -n omega-system get service omega-v2-core -o jsonpath='{.spec.clusterIP}')"
IMAGE="$(k -n omega-system get deployment omega-v2-core -o jsonpath='{.spec.template.spec.containers[0].image}')"
[[ "$CORE_IP" =~ ^[0-9.]+$ && "$IMAGE" == ghcr.io/anicolas1985/omega-v2-backend@sha256:* ]] || exit 2
PROBE=omega-v2-network-deny-smoke
k -n omega-exec delete job "$PROBE" --ignore-not-found=true --wait=true >/dev/null
cat <<YAML | k -n omega-exec apply -f -
apiVersion: batch/v1
kind: Job
metadata:
  name: $PROBE
  namespace: omega-exec
  labels:
    app.kubernetes.io/part-of: omega-v2-test
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 120
  ttlSecondsAfterFinished: 300
  template:
    metadata:
      labels:
        app.kubernetes.io/part-of: omega-v2-test
        omega-role: scanner
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      imagePullSecrets:
        - name: omega-ghcr
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: probe
          image: $IMAGE
          command:
            - python3
            - -c
            - |
              import socket
              for target, port in [("$CORE_IP", 8080), ("1.1.1.1", 443)]:
                  try:
                      socket.create_connection((target, port), timeout=3).close()
                  except OSError:
                      pass
                  else:
                      raise SystemExit("ERROR: scanner puede conectarse a " + target)
              print("Scanner sin acceso a red interna ni externa: verificado")
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: ["ALL"]}
          resources:
            requests: {cpu: 30m, memory: 64Mi}
            limits: {cpu: 100m, memory: 128Mi}
YAML
if ! k -n omega-exec wait --for=condition=complete "job/$PROBE" --timeout=150s; then
  k -n omega-exec describe job "$PROBE" || true
  k -n omega-exec logs "job/$PROBE" --tail=60 || true
  exit 2
fi
k -n omega-exec logs "job/$PROBE" --tail=15
k -n omega-exec delete job "$PROBE" --wait=true
curl --noproxy '*' -fsS "$BASE/api/evaluations/$EID/normalized" | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["status"] == "completa"'
for report in ejecutivo tecnico remediacion; do
  curl --noproxy '*' -fsS "$BASE/api/evaluations/$EID/reports/$report" | grep -q 'BORRADOR NO APROBADO'
done
echo "OMEGA v2: E2E, catálogo, informes y denegación de red verificados"
