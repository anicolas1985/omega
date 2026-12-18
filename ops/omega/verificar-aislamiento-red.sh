#!/usr/bin/env bash
# Verifica que la NetworkPolicy de omega-exec se aplica de verdad.
#
# 1) Control positivo: un pod omega-role=transfer DEBE llegar al Core (la
#    política lo permite). Si no llega, la prueba no es concluyente.
# 2) Prueba negativa: un pod omega-role=scanner NO debe llegar ni al Core
#    ni a internet. Si alguno responde, la política no se aplica.
#
# Se mide solo si se abre la conexión TCP, no el código HTTP.
# Los pods cumplen PodSecurity restricted y declaran recursos (cuota).
#
# Uso: ops/omega/verificar-aislamiento-red.sh [contexto-kubectl]
set -euo pipefail

CONTEXTO="${1:-${KUBE_CONTEXT:-$(kubectl config current-context)}}"
NS="omega-exec"
CORE_SVC="omega-v2-core"
EXTERNO="example.com:80"

k() { kubectl --context "$CONTEXTO" "$@"; }

# Overrides que cumplen PodSecurity restricted y la cuota del namespace.
overrides() {
  local nombre="$1" host="$2" puerto="$3"
  cat <<EOF
{"spec":{
  "securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},
  "containers":[{
    "name":"$nombre",
    "image":"busybox:1.36",
    "command":["nc","-z","-w","5","$host","$puerto"],
    "resources":{"requests":{"cpu":"10m","memory":"16Mi"},"limits":{"cpu":"100m","memory":"32Mi"}},
    "securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},
      "runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}}
  }]
}}
EOF
}

k -n "$NS" get networkpolicy default-deny >/dev/null
CORE="$(k -n omega-system get svc "$CORE_SVC" -o jsonpath='{.spec.clusterIP}'):8080"
EXT_HOST="${EXTERNO%:*}"; EXT_PUERTO="${EXTERNO##*:}"

fallos=0
# probar <etiqueta> <rol> <host> <puerto> <esperado: abierto|bloqueado>
probar() {
  local etiqueta="$1" rol="$2" host="$3" puerto="$4" esperado="$5"
  local nombre="prueba-red-$RANDOM" salida rc=0
  salida=$(k -n "$NS" run "$nombre" --rm -i --restart=Never \
       --labels=omega-role="$rol" --image=busybox:1.36 \
       --overrides="$(overrides "$nombre" "$host" "$puerto")" 2>&1) || rc=$?
  # Si el pod no se crea (cuota, PodSecurity), no hay medición: se corta con error.
  if grep -q "Error from server" <<<"$salida"; then
    echo "ERROR: no se pudo crear el pod de prueba para $etiqueta:" >&2
    echo "$salida" >&2
    exit 2
  fi
  local conecta=no
  [ "$rc" -eq 0 ] && conecta=si
  if [ "$esperado" = abierto ]; then
    if [ "$conecta" = si ]; then echo "OK: $etiqueta alcanzable (control)"
    else echo "FALLO: $etiqueta no alcanzable; el control no es válido" >&2; fallos=$((fallos + 1)); fi
  else
    if [ "$conecta" = no ]; then echo "OK: $etiqueta bloqueado"
    else echo "FALLO: $etiqueta respondió (el aislamiento no se aplica)" >&2; fallos=$((fallos + 1)); fi
  fi
}

probar "Core desde transfer" transfer "${CORE%:*}" "${CORE##*:}" abierto
probar "Core desde scanner" scanner "${CORE%:*}" "${CORE##*:}" bloqueado
probar "internet desde scanner" scanner "$EXT_HOST" "$EXT_PUERTO" bloqueado

if [ "$fallos" -gt 0 ]; then
  exit 1
fi
echo "Aislamiento verificado en $NS, con control positivo."
