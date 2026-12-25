#!/usr/bin/env bash
# Vuelca el estado del clúster efímero a una carpeta para subirla como artefacto (se corre con `if: always()`).
#   diagnostico-efimero.sh <carpeta>
# Tolera que el clúster no exista: lo que no se pueda leer queda anotado y no hace fallar el paso.
set -uo pipefail
DIR="${1:?carpeta}"
CTX="${KUBE_CONTEXT:-kind-omega-efimero}"
mkdir -p "$DIR/pods" "$DIR/logs"
k() { kubectl --context "$CTX" "$@"; }
if ! k get nodes >/dev/null 2>&1; then echo "sin clúster $CTX (falló antes de crearlo o ya se borró)" > "$DIR/SIN-CLUSTER.txt"; exit 0; fi
k get nodes -o wide > "$DIR/nodos.txt" 2>&1
k get pods,jobs,pvc,deploy -A -o wide > "$DIR/recursos.txt" 2>&1
k get events -A --sort-by=.lastTimestamp > "$DIR/events.txt" 2>&1
k get resourcequota -A -o yaml > "$DIR/cuotas.yaml" 2>&1
k get validatingadmissionpolicy,validatingadmissionpolicybinding > "$DIR/admision.txt" 2>&1
for ns in omega-system-desa omega-exec-desa; do
  k -n "$ns" get pods -o name 2>/dev/null | while read -r p; do
    n="${ns}_${p#pod/}"
    k -n "$ns" describe "$p" > "$DIR/pods/$n.describe.txt" 2>&1
    k -n "$ns" logs "$p" --all-containers --tail=500 > "$DIR/logs/$n.log" 2>&1
    k -n "$ns" logs "$p" --all-containers --previous --tail=200 > "$DIR/logs/$n.previous.log" 2>/dev/null || rm -f "$DIR/logs/$n.previous.log"
  done
done
{ df -h /; free -m; docker system df; } > "$DIR/runner.txt" 2>&1
docker exec omega-efimero-control-plane crictl images > "$DIR/imagenes-nodo.txt" 2>&1 || true
echo "diagnóstico en $DIR"
