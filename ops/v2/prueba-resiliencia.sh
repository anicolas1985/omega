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
restore_worker=no
cleanup() { if [[ "$restore_worker" == yes ]]; then k -n omega-system scale deploy/omega-v2-worker --replicas=1 >/dev/null || true; fi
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
ACTIVE="$(api "$BASE/api/evaluations" | python3 -c 'import json,sys; print(sum(e["state"] in ("queued","running","cancelling") for e in json.load(sys.stdin)["evaluations"]))')"
[[ "$ACTIVE" == 0 ]] || { echo "Hay $ACTIVE evaluaciones activas: no se interrumpe el Worker" >&2; exit 3; }
new_eval() { post /api/evaluations '{"input_id":"demo","priority":"normal"}' | field '["id"]'; }
state() { api "$BASE/api/evaluations/$1" | field '["state"]'; }
leftovers() { k -n omega-exec get jobs,pvc,secrets -l "omega-evaluation=$1" --no-headers 2>/dev/null | wc -l; }
wait_state() { for _ in $(seq 1 "$3"); do s="$(state "$1")"; [[ " $2 " == *" $s "* ]] && { echo "$s"; return 0; }; sleep 3; done; state "$1"; }
wait_stage() {
  local eid="$1" requested="${2:-}" stage
  for _ in $(seq 1 120); do
    stage="$(api "$BASE/api/evaluations/$eid" | python3 -c '
import json, sys
evaluation = json.load(sys.stdin)
target = sys.argv[1]
stages = [task["stage"] for task in evaluation["tasks"] if task["state"] == "running"]
print(next((s for s in stages if s in ("prepare", "scan", "collect") and (not target or s == target)),
           "terminal" if evaluation["state"] in ("succeeded", "failed", "partial", "cancelled") else ""))' "$requested")"
    [[ "$stage" != terminal ]] || return 1
    if [[ -n "$stage" ]]; then echo "$stage"; return 0; fi
    sleep 1
  done
  return 1
}
RESULTS=()
check() { if [[ "$2" == ok ]]; then RESULTS+=("OK   $1"); else RESULTS+=("FALLA $1: $2"); fi; }

echo "== 1. Cancelar en cola (Worker detenido) =="
[[ "$(k -n omega-system get deploy/omega-v2-worker -o jsonpath='{.spec.replicas}')" == 1 ]] || { echo "La prueba requiere un Worker activo"; exit 3; }
restore_worker=yes
k -n omega-system scale deploy/omega-v2-worker --replicas=0 >/dev/null
k -n omega-system wait --for=delete pod -l app=omega-v2-worker --timeout=120s >/dev/null 2>&1 || true
E1="$(new_eval)"; post "/api/evaluations/$E1/cancel" >/dev/null
R="$(post "/api/evaluations/$E1/cancel" | field '["requested"]')"
k -n omega-system scale deploy/omega-v2-worker --replicas=1 >/dev/null
k -n omega-system rollout status deploy/omega-v2-worker --timeout=180s >/dev/null
restore_worker=no
sleep 10
[[ "$(state "$E1")" == cancelled && "$R" == False && "$(leftovers "$E1")" == 0 ]] && check "cancelar en cola, idempotente, nunca ejecutada" ok || check "cancelar en cola" "$(state "$E1") requested=$R"

echo "== 2. Cancelar en ejecución =="
for stage in prepare scan collect; do
  E2="$(new_eval)"
  if ! wait_stage "$E2" "$stage" >/dev/null; then
    post "/api/evaluations/$E2/cancel" >/dev/null
    echo "No se observó $stage en $E2" >&2
    exit 2
  fi
  post "/api/evaluations/$E2/cancel" >/dev/null
  F="$(wait_state "$E2" "cancelled failed succeeded partial" 100)"
  sleep 5
  DETAIL="$(api "$BASE/api/evaluations/$E2")"
  if [[ "$F" == cancelled && "$(leftovers "$E2")" == 0 ]] && python3 -c '
import json, sys
evaluation = json.load(sys.stdin)
assert evaluation["state"] == "cancelled"
assert any(t["stage"] == sys.argv[1] and t["state"] == "cancelled" for t in evaluation["tasks"])
' "$stage" <<< "$DETAIL"; then
    check "cancelación efectiva durante $stage, terminal y sin residuos" ok
  else
    check "cancelación durante $stage" "estado=$F; revisar tareas de $E2"
  fi
done

echo "== 3. Reinicio del Worker con Jobs activos =="
E3="$(new_eval)"; STAGE3="$(wait_stage "$E3")"
k -n omega-system rollout restart deploy/omega-v2-worker >/dev/null
k -n omega-system rollout status deploy/omega-v2-worker --timeout=180s >/dev/null
F3="$(wait_state "$E3" "failed cancelled succeeded partial" 60)"
sleep 30
INTERRUPTED="$(api "$BASE/api/evaluations/$E3" | python3 -c 'import json,sys; print(sum(t["state"] in ("interrupted","cancelled","cleanup_failed","failed") for t in json.load(sys.stdin)["tasks"]))')"
[[ "$F3" =~ ^(failed|cancelled)$ && "$INTERRUPTED" -gt 0 && "$(state "$E3")" == "$F3" && "$(leftovers "$E3")" == 0 ]] && check "reinicio durante $STAGE3: $F3, sin doble ejecución ni residuos ($INTERRUPTED tareas cortadas)" ok || check "reinicio del Worker" "$F3 residuos=$(leftovers "$E3")"

echo "== 4. Evaluación normal después de las pruebas =="
E4="$(new_eval)"; F4="$(wait_state "$E4" "succeeded failed partial cancelled" 200)"
[[ "$F4" == succeeded ]] && check "el sistema vuelve a operar normalmente" ok || check "evaluación posterior" "$F4"

printf '%s\n' "${RESULTS[@]}"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then { echo "### Resiliencia OMEGA v2 (#16)"; printf -- '- %s\n' "${RESULTS[@]}"; } >> "$GITHUB_STEP_SUMMARY"; fi
! printf '%s\n' "${RESULTS[@]}" | grep -q '^FALLA'
