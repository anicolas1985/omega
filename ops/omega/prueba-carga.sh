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
read -r -a NODES <<< "$(k get nodes -o jsonpath='{.items[*].metadata.name}')"
NODE="${NODES[0]}"
DISK_BEFORE="$(k get --raw "/api/v1/nodes/$NODE/proxy/stats/summary" | python3 -c 'import json,sys;f=json.load(sys.stdin)["node"]["fs"];print(f["usedBytes"])')"
DONE=no
for _ in $(seq 1 180); do
  # Cada nodo devuelve un documento JSON completo, que puede ocupar muchas líneas.
  for n in "${NODES[@]}"; do
    k get --raw "/api/v1/nodes/$n/proxy/stats/summary" > "$WORK/$n.json"
  done
  SAMPLE="$(python3 - "$WORK" "${NODES[@]}" <<'PY'
import json
import pathlib
import sys

cpu = memory = pods = 0
for node in sys.argv[2:]:
    summary = json.loads((pathlib.Path(sys.argv[1]) / (node + ".json")).read_text())
    for pod in summary["pods"]:
        if pod["podRef"]["namespace"] != "omega-exec":
            continue
        for container in pod.get("containers", []):
            usage = (container.get("cpu") or {}).get("usageNanoCores")
            working_set = (container.get("memory") or {}).get("workingSetBytes")
            if usage is not None and working_set:
                cpu += usage
                memory += working_set
            else:
                break
        else:
            pods += bool(pod.get("containers"))
            continue
        # Las muestras parciales no representan el consumo del namespace.
        print(0, 0, 0)
        sys.exit(0)
print(cpu // 1000000, (memory + 1048575) // 1048576, pods)
PY
)"
  read -r CPU MEM PODS <<< "$SAMPLE"
  if (( PODS > 0 && MEM > 0 )); then
    TOP_OK=yes
    (( CPU > PEAK_CPU )) && PEAK_CPU=$CPU
    (( MEM > PEAK_MEM )) && PEAK_MEM=$MEM
    (( PODS > PEAK_PODS )) && PEAK_PODS=$PODS
  fi
  k -n omega-exec get resourcequota omega-exec-budget -o json | python3 -c '
import json, sys
quota = json.load(sys.stdin)["status"]
keys = ("requests.storage", "persistentvolumeclaims")
print("Cuota de persistencia (usado/límite):", {k: (quota["used"][k], quota["hard"][k]) for k in keys})'
  STATES="$(for id in "${IDS[@]}"; do api "$BASE/api/evaluations/$id" | python3 -c 'import json,sys;print(json.load(sys.stdin)["state"])'; done | sort | uniq -c | tr '\n' ' ')"
  if ! grep -qE "queued|running|cancelling" <<< "$STATES"; then DONE=yes; break; fi
  sleep 5
done
ELAPSED=$(( $(date +%s) - START ))
QUOTA="$(k -n omega-exec get resourcequota omega-exec-budget -o jsonpath='{.status.used}' )"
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
[[ "$TOP_OK" == yes ]] || { echo "Sin muestra completa de CPU y memoria de Pods activos" >&2; exit 2; }
[[ "$DONE" == yes && "$STATES" =~ ^[[:space:]]*${N}[[:space:]]+succeeded[[:space:]]*$ && "$LEFT" == 0 ]] || { echo "La carga no terminó limpia" >&2; exit 2; }
