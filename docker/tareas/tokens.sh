#!/usr/bin/env bash
# Guarda los tokens de GitHub y DefectDojo en /datos/secretos, sin mostrarlos.
# Uso:  docker compose exec omega omega tokens
# Enter deja cada token como está. Si el orquestador monta secretos en /run/secrets, esos tienen prioridad.
set -euo pipefail
SECRETOS="${OMEGA_DATOS:-/datos}/secretos"
mkdir -p "$SECRETOS"
chmod 700 "$SECRETOS"

guardar() {   # guardar archivo "pregunta"
  local valor=""
  if [ -t 0 ]; then read -rsp "$2" valor; echo; else IFS= read -r valor || true; fi
  if [ -n "$valor" ]; then
    ( umask 077; printf '%s\n' "$valor" > "$SECRETOS/$1" )
    echo "  guardado."
  else
    echo "  sin cambios."
  fi
}

guardar github.token "Token de GitHub (solo lectura, Contents: Read-only): "
guardar defectdojo.token "Token de API v2 de DefectDojo (Enter si todavía no lo usás): "
