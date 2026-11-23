#!/usr/bin/env bash
# Prueba real de cancelación y recuperación en Ganimede (#16). Interrumpe el Worker, por eso
# SOLO corre si no hay evaluaciones activas de otras personas.
set -Eeuo pipefail
CTX=k3d-security-lab
[[ "$(hostname -s)" == ganimede ]] || exit 2
k() { kubectl --context "$CTX" "$@"; }
PORT=18184
k -n omega-system port-forward --address 127.0.0.1 svc/omega-v2-core "$PORT:8080" >/dev/null 2>&1 &
PF=$!
WORK="$(mktemp -d)"
cleanup() { k -n omega-system scale deploy/omega-v2-worker --replicas=1 >/dev/null 2>&1 || true
            k -n omega-system exec deploy/omega-v2-core -- python3 -m omega_v2.auth desactivar smoke.resiliencia >/dev/null 2>&1 || true
            kill "$PF" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
BASE="http://127.0.0.1:$PORT"
for _ in $(seq 1 20); do curl --noproxy '*' -fsS "$BASE/salud" >/dev/null 2>&1 && break; sleep 1; done
python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$WORK/pw"
k -n omega-system exec -i deploy/omega-v2-core -- python3 -m omega_v2.auth asegurar smoke.resiliencia analista < "$WORK/pw" >/dev/null
python3 -c 'import json,sys; print(json.dumps({"username":"smoke.resiliencia","password":open(sys.argv[1]).read().strip()}))' "$WORK/pw" > "$WORK/login"
curl --noproxy '*' -fsS -c "$WORK/jar" -X POST "$BASE/api/session" -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' --data @"$WORK/login" >/dev/null
api() { curl --noproxy '*' -fsS -b "$WORK/jar" "$@"; }
post() { local b="${2:-}"; [[ -n "$b" ]] || b='{}'; api -X POST "$BASE$1" -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' -d "$b"; }
field() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }
ACTIVE="$(api "$BASE/api/dashboard" | field '["active"]')"
[[ "$ACTIVE" == 0 ]] || { echo "Hay $ACTIVE evaluaciones activas: no se interrumpe el Worker" >&2; exit 3; }
new_eval() { post /api/evaluations '{"input_id":"demo","priority":"normal"}' | field '["id"]'; }
state() { api "$BASE/api/evaluations/$1" | field '["state"]'; }
leftovers() { k -n omega-exec get jobs,pvc,secrets -l "omega-evaluation=$1" --no-headers 2>/dev/null | wc -l; }
wait_state() { for _ in $(seq 1 "$3"); do s="$(state "$1")"; [[ " $2 " == *" $s "* ]] && { echo "$s"; return 0; }; sleep 3; done; state "$1"; }
wait_stage() { for _ in $(seq 1 60); do
  s="$(api "$BASE/api/evaluations/$1" | python3 -c 'import json,sys; t=[x for x in json.load(sys.stdin)["tasks"] if x["state"]=="running" and x["stage"]!="cleanup"]; print(t[0]["stage"] if t else "")')"
  [[ -n "$s" ]] && { echo "$s"; return 0; }; sleep 2; done; echo ""; }
RESULTS=()
check() { if [[ "$2" == ok ]]; then RESULTS+=("OK   $1"); else RESULTS+=("FALLA $1: $2"); fi; }

echo "== 1. Cancelar en cola (Worker detenido) =="
k -n omega-system scale deploy/omega-v2-worker --replicas=0 >/dev/null
k -n omega-system wait --for=delete pod -l app=omega-v2-worker --timeout=120s >/dev/null 2>&1 || true
E1="$(new_eval)"; post "/api/evaluations/$E1/cancel" >/dev/null
R="$(post "/api/evaluations/$E1/cancel" | field '["requested"]')"
k -n omega-system scale deploy/omega-v2-worker --replicas=1 >/dev/null
k -n omega-system rollout status deploy/omega-v2-worker --timeout=180s >/dev/null
sleep 10
[[ "$(state "$E1")" == cancelled && "$R" == False && "$(leftovers "$E1")" == 0 ]] && check "cancelar en cola, idempotente, nunca ejecutada" ok || check "cancelar en cola" "$(state "$E1") requested=$R"

echo "== 2. Cancelar en ejecución =="
E2="$(new_eval)"; STAGE="$(wait_stage "$E2")"
post "/api/evaluations/$E2/cancel" >/dev/null
F="$(wait_state "$E2" "cancelled failed succeeded partial" 100)"
sleep 20
[[ "$F" == cancelled && "$(state "$E2")" == cancelled && "$(leftovers "$E2")" == 0 ]] && check "cancelar durante $STAGE: terminal y sin residuos" ok || check "cancelar durante $STAGE" "$F/$(state "$E2") residuos=$(leftovers "$E2")"

echo "== 3. Reinicio del Worker con Jobs activos =="
E3="$(new_eval)"; STAGE3="$(wait_stage "$E3")"
k -n omega-system rollout restart deploy/omega-v2-worker >/dev/null
k -n omega-system rollout status deploy/omega-v2-worker --timeout=180s >/dev/null
F3="$(wait_state "$E3" "failed cancelled succeeded partial" 60)"
sleep 30
INTERRUPTED="$(api "$BASE/api/evaluations/$E3" | python3 -c 'import json,sys; print(sum(t["state"] in ("interrupted","cancelled","cleanup_failed","failed") for t in json.load(sys.stdin)["tasks"]))')"
[[ "$F3" != succeeded && "$(state "$E3")" == "$F3" && "$(leftovers "$E3")" == 0 ]] && check "reinicio durante $STAGE3: $F3, sin doble ejecución ni residuos ($INTERRUPTED tareas cortadas)" ok || check "reinicio del Worker" "$F3 residuos=$(leftovers "$E3")"

echo "== 4. Evaluación normal después de las pruebas =="
E4="$(new_eval)"; F4="$(wait_state "$E4" "succeeded failed partial cancelled" 200)"
[[ "$F4" == succeeded ]] && check "el sistema vuelve a operar normalmente" ok || check "evaluación posterior" "$F4"

printf '%s\n' "${RESULTS[@]}"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then { echo "### Resiliencia OMEGA v2 (#16)"; printf -- '- %s\n' "${RESULTS[@]}"; } >> "$GITHUB_STEP_SUMMARY"; fi
! printf '%s\n' "${RESULTS[@]}" | grep -q '^FALLA'
