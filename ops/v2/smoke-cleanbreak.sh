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
curl --noproxy '*' -fsS "$BASE/v2" >/dev/null
EID="$(curl --noproxy '*' -fsS -X POST "$BASE/api/evaluations" \
  -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' \
  -d '{"input_id":"demo","priority":"normal"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')"
echo "Smoke OMEGA v2: evaluación $EID"
for _ in $(seq 1 180); do
  DETAIL="$(curl --noproxy '*' -fsS "$BASE/api/evaluations/$EID")"
  RESULT="$(printf '%s' "$DETAIL" | python3 -c 'import json,sys;v=json.load(sys.stdin);print(v["state"]+"|"+str(len(v["artifacts"])))')"
  echo "Estado: $RESULT"
  if [[ "$RESULT" == succeeded\|2 ]]; then
    for engine in cdxgen semgrep; do
      curl --noproxy '*' -fsS "$BASE/api/evaluations/$EID/artifacts/$engine" >/dev/null
    done
    echo "OMEGA v2: E2E aprobado, dos artefactos recuperados"
    exit 0
  fi
  case "$RESULT" in failed\|*|cancelled\|*|timed_out\|*|partial\|*|blocked\|*)
    echo "E2E falló: $DETAIL" >&2
    k -n omega-system logs deployment/omega-v2-worker --tail=70 || true
    exit 2 ;;
  esac
  sleep 5
done
echo "E2E agotó espera; conservar legacy" >&2
exit 2
