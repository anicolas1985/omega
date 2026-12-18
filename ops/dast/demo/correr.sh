#!/bin/sh
# Corre la demostración de DAST en el entorno de despliegue. Idempotente: borra la corrida anterior.
# Uso: sh ops/dast/demo/correr.sh   (CONTEXTO por defecto: ${KUBE_CONTEXT:-$(kubectl config current-context)})
set -eu
CTX="${CONTEXTO:-${KUBE_CONTEXT:-$(kubectl config current-context)}}"
RAIZ="$(cd "$(dirname "$0")/../../.." && pwd)"
K="kubectl --context $CTX -n omega-dast"
$K delete job dast-demo --ignore-not-found
$K create configmap dast-demo-arnes --from-file=arnes.py="$RAIZ/ops/dast/arnes.py" --dry-run=client -o yaml | $K apply -f -
$K create configmap dast-demo-plan --from-file=plan.json="$RAIZ/ops/dast/demo/plan.json" --dry-run=client -o yaml | $K apply -f -
$K create configmap dast-demo-app --from-file=app.py="$RAIZ/ops/dast/demo/app.py" --dry-run=client -o yaml | $K apply -f -
$K apply -f "$RAIZ/infra/k8s/omega-dast/job-demo.yaml"
# Espera a que el contenedor del arnés termine (el Job de demo no termina solo: la app sigue corriendo).
$K wait --for=jsonpath='{.status.containerStatuses[?(@.name=="arnes")].state.terminated.exitCode}'=0 \
  pod -l omega-role=validacion-dinamica --timeout=400s || true
$K logs -l omega-role=validacion-dinamica -c arnes --tail=-1
