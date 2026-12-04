#!/usr/bin/env bash
# Verifica que la NetworkPolicy de denegación total se aplica de verdad.
#
# Crea un pod efímero con la etiqueta de scanner en omega-exec y comprueba que
# NO llega al Core ni a internet. Si alguno de los dos responde, la política
# existe pero el CNI no la está aplicando.
#
# El pod cumple PodSecurity "restricted" (namespace omega-exec lo exige).
#
# Uso: ops/omega/verificar-aislamiento-red.sh [contexto-kubectl]
set -euo pipefail

CONTEXTO="${1:-k3d-security-lab}"
NS="omega-exec"
# Destinos como host:puerto. Se mide solo si se abre la conexión TCP,
# no el código HTTP: un 401 del Core también significa que hay red.
CORE="omega-v2-core.omega-system.svc.cluster.local:8080"
EXTERNO="example.com:80"

k() { kubectl --context "$CONTEXTO" "$@"; }

# Overrides que cumplen PodSecurity restricted para un pod de prueba.
overrides() {
  local nombre="$1" host="$2" puerto="$3"
  cat <<EOF
{"spec":{
  "securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},
  "containers":[{
    "name":"$nombre",
    "image":"busybox:1.36",
    "command":["nc","-z","-w","5","$host","$puerto"],
    "securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},
      "runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}}
  }]
}}
EOF
}

k -n "$NS" get networkpolicy default-deny >/dev/null

fallos=0
probar() {
  local etiqueta="$1" destino="$2"
  local host="${destino%:*}" puerto="${destino##*:}"
  local nombre="prueba-red-$RANDOM"
  # nc debe fallar (timeout o conexión rechazada). Si conecta, es un fallo.
  if k -n "$NS" run "$nombre" --rm -i --restart=Never \
       --labels=omega-role=scanner --image=busybox:1.36 \
       --overrides="$(overrides "$nombre" "$host" "$puerto")" >/dev/null 2>&1; then
    echo "FALLO: $etiqueta respondió (el aislamiento no se aplica)" >&2
    fallos=$((fallos + 1))
  else
    echo "OK: $etiqueta bloqueado"
  fi
}

probar "Core" "$CORE"
probar "internet" "$EXTERNO"

if [ "$fallos" -gt 0 ]; then
  exit 1
fi
echo "Aislamiento verificado en $NS."
