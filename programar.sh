#!/usr/bin/env bash
# programar.sh - deja a Omega funcionando solo en el servidor, según la programación de la web.
#
# Uso:   ./programar.sh instalar      activa el programador (revisa la programación cada minuto)
#        ./programar.sh tokens        guarda los tokens de GitHub y DefectDojo para los escaneos programados
#        ./programar.sh estado        muestra si está activo, qué tokens hay y las últimas corridas
#        ./programar.sh listar        muestra los repos programados y su próxima ejecución
#        ./programar.sh correr        hace una pasada ahora, sin esperar al minuto siguiente
#        ./programar.sh desinstalar   desactiva el programador (la programación y los informes quedan)
# Los repos y frecuencias se cargan desde la web (./web.sh iniciar).
set -euo pipefail
AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/comun.sh
. "$AQUI/lib/comun.sh"

ayuda() { sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
MARCA="# omega-programador"
SECRETOS="$DATOS/secretos"

linea_cron() {
  printf '* * * * * OMEGA_DATOS=%q OMEGA_IMAGEN=%q /usr/bin/python3 %q >> %q 2>&1 %s\n' \
    "$DATOS" "$IMAGEN" "$AQUI/programador.py" "$DATOS/historial/programador.log" "$MARCA"
}

sin_omega_en_cron() { crontab -l 2>/dev/null | grep -v -F "$MARCA" || true; }

instalar() {
  command -v crontab >/dev/null 2>&1 || error "falta cron: sudo apt-get install -y cron"
  command -v python3 >/dev/null 2>&1 || error "falta python3: sudo apt-get install -y python3"
  exigir_docker
  exigir_imagen
  preparar_datos
  ( umask 077
    : > "$SECRETOS/entorno.env"
    for v in "${VARIABLES_PROXY[@]}" OMEGA_MEMORIA OMEGA_CPUS; do
      if [ -n "${!v:-}" ]; then printf '%s=%s\n' "$v" "${!v}" >> "$SECRETOS/entorno.env"; fi
    done )
  { sin_omega_en_cron; linea_cron; } | crontab -
  echo "Programador activo: revisa la programación cada minuto."
  echo "Proxy guardado para los escaneos programados: $(grep -c PROXY "$SECRETOS/entorno.env" || true) variable(s)."
  [ -f "$SECRETOS/github.token" ] || echo "Falta el token de GitHub para repos privados: ./programar.sh tokens"
}

guardar_token() {   # guardar_token archivo "pregunta"
  local valor=""
  leer_secreto valor "$2"
  if [ -n "$valor" ]; then
    ( umask 077; printf '%s\n' "$valor" > "$SECRETOS/$1" )
    echo "  guardado."
  else
    echo "  sin cambios."
  fi
}

tokens() {
  preparar_datos
  echo "Enter deja el token como está. Los tokens se guardan en $SECRETOS, solo legibles por tu usuario."
  guardar_token github.token "Token de GitHub (solo lectura, Contents: Read-only): "
  guardar_token defectdojo.token "Token de API v2 de DefectDojo: "
}

estado() {
  if crontab -l 2>/dev/null | grep -q -F "$MARCA"; then echo "Programador: activo"; else echo "Programador: inactivo (./programar.sh instalar)"; fi
  for t in github defectdojo; do
    if [ -s "$SECRETOS/$t.token" ]; then echo "Token $t: cargado"; else echo "Token $t: falta"; fi
  done
  "$AQUI/web.sh" estado || true
  echo "Últimas corridas:"
  if [ -f "$DATOS/historial/corridas.jsonl" ]; then
    tail -n 5 "$DATOS/historial/corridas.jsonl" | python3 -c '
import json, sys
for linea in sys.stdin:
    c = json.loads(linea)
    r = "OK" if c["resultado"] == "ok" else "falló en " + str(c["paso_fallido"])
    print("  " + c["inicio"].replace("T", " ") + "  " + c["repo"] + "  " + r)'
  else
    echo "  todavía ninguna"
  fi
}

exigir_no_root
case "${1:-}" in
  instalar) instalar ;;
  tokens) tokens ;;
  estado) estado ;;
  listar) OMEGA_DATOS="$DATOS" python3 "$AQUI/programador.py" --listar ;;
  correr) OMEGA_DATOS="$DATOS" OMEGA_IMAGEN="$IMAGEN" python3 "$AQUI/programador.py" && echo "Pasada terminada. Ver: ./programar.sh estado" ;;
  desinstalar) sin_omega_en_cron | crontab - && echo "Programador desactivado." ;;
  *) ayuda; exit 2 ;;
esac
