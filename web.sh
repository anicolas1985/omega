#!/usr/bin/env bash
# web.sh - web de gestión de Omega: repos programados, historial de corridas y ajustes.
#
# Uso:   ./web.sh iniciar     levanta la web (queda prendida y vuelve sola si el servidor reinicia)
#        ./web.sh detener     la apaga
#        ./web.sh reiniciar   la apaga y la vuelve a levantar (por ejemplo, después de ./construir.sh)
#        ./web.sh estado      muestra si está prendida
# Escucha solo dentro del servidor, en http://127.0.0.1:$OMEGA_WEB_PUERTO (por defecto 8080).
# Desde tu PC:  ssh -L 8080:127.0.0.1:8080 USUARIO@SERVIDOR   y abrí http://localhost:8080
# La web no tiene acceso a los tokens ni a Docker: solo edita la programación y los ajustes.
set -euo pipefail
AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/comun.sh
. "$AQUI/lib/comun.sh"

ayuda() { sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
PUERTO="${OMEGA_WEB_PUERTO:-8080}"
NOMBRE="omega-web"

iniciar() {
  exigir_imagen
  preparar_datos
  docker rm -f "$NOMBRE" >/dev/null 2>&1 || true
  docker run -d --name "$NOMBRE" --restart unless-stopped \
    --read-only --tmpfs "/tmp:rw,nosuid,nodev,size=64m" \
    --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 128 --memory 256m --cpus 1 \
    --user "$(id -u):$(id -g)" \
    -p "127.0.0.1:$PUERTO:8080" \
    -v "$DATOS/config:/config" \
    -v "$DATOS/historial:/historial:ro" \
    -v "$DATOS/informes:/informes:ro" \
    "$IMAGEN" web >/dev/null
  sleep 2
  if docker exec "$NOMBRE" python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/salud')" 2>/dev/null; then
    echo "Web lista en el servidor: http://127.0.0.1:$PUERTO"
    echo "Desde tu PC:  ssh -L $PUERTO:127.0.0.1:$PUERTO USUARIO@SERVIDOR   y abrí http://localhost:$PUERTO"
  else
    echo "La web no respondió. Últimas líneas:" >&2
    docker logs --tail 20 "$NOMBRE" >&2 || true
    exit 1
  fi
}

exigir_no_root
exigir_docker
case "${1:-}" in
  iniciar) iniciar ;;
  detener) docker rm -f "$NOMBRE" >/dev/null 2>&1 && echo "Web detenida." || echo "La web no estaba prendida." ;;
  reiniciar) iniciar ;;
  estado)
    if [ "$(docker inspect -f '{{.State.Running}}' "$NOMBRE" 2>/dev/null)" = "true" ]; then
      echo "Web prendida en http://127.0.0.1:$PUERTO"
    else
      echo "Web apagada. Para prenderla: ./web.sh iniciar"
    fi ;;
  *) ayuda; exit 2 ;;
esac
