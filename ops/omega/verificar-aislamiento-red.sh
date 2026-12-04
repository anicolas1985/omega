#!/usr/bin/env bash
# Verifica que la NetworkPolicy de denegación total se aplica de verdad.
#
# Crea un pod efímero con la etiqueta de scanner en omega-exec y comprueba que
# NO llega al Core ni a internet. Si alguno de los dos responde, la política
# existe pero el CNI no la está aplicando.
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

k -n "$NS" get networkpolicy default-deny >/dev/null

fallos=0
probar() {
  local nombre="$1" url="$2"
  # nc debe fallar (timeout o conexión rechazada). Si conecta, es un fallo.
  local host="${url%:*}" puerto="${url##*:}"
  if k -n "$NS" run "prueba-red-$RANDOM" --rm -i --restart=Never \
       --labels=omega-role=scanner --image=busybox:1.36 \
       --command -- nc -z -w 5 "$host" "$puerto" >/dev/null 2>&1; then
    echo "FALLO: $nombre respondió (el aislamiento no se aplica)" >&2
    fallos=$((fallos + 1))
  else
    echo "OK: $nombre bloqueado"
  fi
}

probar "Core" "$CORE"
probar "internet" "$EXTERNO"

if [ "$fallos" -gt 0 ]; then
  exit 1
fi
echo "Aislamiento verificado en $NS."
