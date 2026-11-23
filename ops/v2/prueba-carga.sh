#!/usr/bin/env bash
# Prueba de carga real: N evaluaciones simultáneas; mide CPU/memoria de los Jobs, uso de cuota y disco
# del nodo. Usa usuarios descartables del smoke. No modifica datos más allá de las evaluaciones creadas.
set -Eeuo pipefail
CTX=k3d-security-lab
[[ "$(hostname -s)" == ganimede ]] || exit 2
N="${1:-4}"
k() { kubectl --context "$CTX" "$@"; }
PORT=18183
k -n omega-system port-forward --address 127.0.0.1 svc/omega-v2-core "$PORT:8080" >/dev/null 2>&1 &
PF=$!
WORK="$(mktemp -d)"
cleanup() { k -n omega-system exec deploy/omega-v2-core -- python3 -m omega_v2.auth desactivar smoke.carga >/dev/null 2>&1 || true
            kill "$PF" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
BASE="http://127.0.0.1:$PORT"
for _ in $(seq 1 20); do curl --noproxy '*' -fsS "$BASE/salud" >/dev/null 2>&1 && break; sleep 1; done
python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$WORK/pw"
k -n omega-system exec -i deploy/omega-v2-core -- python3 -m omega_v2.auth asegurar smoke.carga analista < "$WORK/pw" >/dev/null
python3 -c 'import json,sys; print(json.dumps({"username":"smoke.carga","password":open(sys.argv[1]).read().strip()}))' "$WORK/pw" > "$WORK/login"
curl --noproxy '*' -fsS -c "$WORK/jar" -X POST "$BASE/api/session" -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' --data @"$WORK/login" >/dev/null
api() { curl --noproxy '*' -fsS -b "$WORK/jar" "$@"; }
IDS=()
START=$(date +%s)
for _ in $(seq 1 "$N"); do
  IDS+=("$(api -X POST "$BASE/api/evaluations" -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' \
    -d '{"input_id":"demo","priority":"normal"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')")
done
echo "Carga: ${#IDS[@]} evaluaciones simultáneas"
PEAK_CPU=0; PEAK_MEM=0; PEAK_PODS=0; TOP_OK=no
NODE="$(k get nodes -o jsonpath='{.items[0].metadata.name}')"
DISK_BEFORE="$(k get --raw "/api/v1/nodes/$NODE/proxy/stats/summary" | python3 -c 'import json,sys;f=json.load(sys.stdin)["node"]["fs"];print(f["usedBytes"])')"
DONE=no
for _ in $(seq 1 180); do
  # CPU y memoria desde el kubelet (stats/summary), la misma fuente que usa metrics-server.
  if SAMPLE="$(for n in $(k get nodes -o jsonpath='{.items[*].metadata.name}'); do k get --raw "/api/v1/nodes/$n/proxy/stats/summary"; echo; done | python3 -c '
import json, sys
cpu = mem = pods = 0
for line in sys.stdin:
    if not line.strip(): continue
    for p in json.loads(line).get("pods", []):
        if p["podRef"]["namespace"] != "omega-exec": continue
        pods += 1
        for c in p.get("containers", []):
            cpu += (c.get("cpu") or {}).get("usageNanoCores", 0) // 1000000
            mem += (c.get("memory") or {}).get("workingSetBytes", 0) // 1048576
print(cpu, mem, pods)' 2>/dev/null)"; then
    TOP_OK=yes
    read -r CPU MEM PODS <<< "$SAMPLE"
    (( CPU > PEAK_CPU )) && PEAK_CPU=$CPU; (( MEM > PEAK_MEM )) && PEAK_MEM=$MEM; (( PODS > PEAK_PODS )) && PEAK_PODS=$PODS
  fi
  STATES="$(for id in "${IDS[@]}"; do api "$BASE/api/evaluations/$id" | python3 -c 'import json,sys;print(json.load(sys.stdin)["state"])'; done | sort | uniq -c | tr '\n' ' ')"
  if ! grep -qE "queued|running|cancelling" <<< "$STATES"; then DONE=yes; break; fi
  sleep 5
done
ELAPSED=$(( $(date +%s) - START ))
QUOTA="$(k -n omega-exec get resourcequota omega-exec-budget -o jsonpath='{.status.used}' 2>/dev/null || echo "sin cuota aplicada")"
DISK_AFTER="$(k get --raw "/api/v1/nodes/$NODE/proxy/stats/summary" | python3 -c 'import json,sys;f=json.load(sys.stdin)["node"]["fs"];print(f["usedBytes"], f["capacityBytes"])')"
read -r USED CAP <<< "$DISK_AFTER"
LEFT="$(k -n omega-exec get jobs,pvc -l app.kubernetes.io/part-of=omega-v2 --no-headers 2>/dev/null | wc -l)"
cat <<RES
Resultado de la carga ($N evaluaciones): $STATES
Métricas de Pods: $([[ $TOP_OK == yes ]] && echo "kubelet stats/summary, muestreo cada 5 s" || echo "NO disponibles: picos en 0 no son medición")
Duración total: ${ELAPSED}s · Pico en omega-exec: ${PEAK_PODS} Pods, ${PEAK_CPU}m CPU, ${PEAK_MEM}Mi memoria
Disco del nodo: $(( (USED - DISK_BEFORE) / 1048576 )) MiB de diferencia · uso $(( USED * 100 / CAP ))% de $(( CAP / 1073741824 )) GiB
Cuota omega-exec al final: $QUOTA · Jobs/PVC residuales: $LEFT
RES
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  { echo "### Prueba de carga OMEGA v2"; echo "- $N evaluaciones: $STATES"; echo "- Duración: ${ELAPSED}s"
    echo "- Pico omega-exec: ${PEAK_PODS} Pods, ${PEAK_CPU}m CPU, ${PEAK_MEM}Mi"
    echo "- Disco del nodo al final: $(( USED * 100 / CAP ))% de $(( CAP / 1073741824 )) GiB"; echo "- Residuales: $LEFT"; } >> "$GITHUB_STEP_SUMMARY"
fi
[[ "$DONE" == yes && "$STATES" != *failed* && "$STATES" != *partial* && "$LEFT" == 0 ]] || { echo "La carga no terminó limpia" >&2; exit 2; }
