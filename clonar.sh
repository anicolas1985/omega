#!/usr/bin/env bash
# clonar.sh - descarga repos de GitHub en $OMEGA_DATOS/repos/<dueño>/<repo>. No escanea.
#
# Uso:   ./clonar.sh --demo                         prepara el repo de prueba incluido (sin internet ni token)
#        ./clonar.sh [-H] [-u USUARIO] repo dueño/repo ...
#        ./clonar.sh [-H] [-u USUARIO] -f lista.txt  un repo por línea (admite comentarios con #)
#   -H          historial completo (para buscar secretos en commits viejos); sin -H, solo el último commit
#   -u USUARIO  dueño por defecto para los repos que no lo indican
# Pide el token de GitHub sin mostrarlo (Enter = sin token, solo repos públicos).
# El token llega solo al contenedor que clona, por la entrada estándar.
set -euo pipefail
AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/comun.sh
. "$AQUI/lib/comun.sh"

ayuda() { sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

exigir_no_root
exigir_docker
exigir_imagen
preparar_datos
flags_comunes

if [ "${1:-}" = "--demo" ]; then
  docker run "${FLAGS[@]}" -v "$DATOS/repos:/repos" "$IMAGEN" demo
  echo "Para escanearlo:  ./escanear.sh demo/repo-demo"
  exit 0
fi

OPCIONES=(); items=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    -H) OPCIONES+=(-H); shift ;;
    -u) [ -n "${2:-}" ] || error "-u necesita un usuario"; OPCIONES+=(-u "$2"); shift 2 ;;
    -f)
      [ -f "${2:-}" ] || error "no existe el archivo ${2:-}"
      while IFS= read -r linea || [ -n "$linea" ]; do
        linea="${linea%%#*}"; linea="$(printf '%s' "$linea" | tr -d '[:space:]\r')"
        [ -n "$linea" ] && items+=("$linea")
      done < "$2"
      shift 2 ;;
    -h|--help) ayuda; exit 0 ;;
    -*) error "opción desconocida: $1" ;;
    *) items+=("$1"); shift ;;
  esac
done
[ "${#items[@]}" -gt 0 ] || { ayuda; exit 2; }

TOKEN=""
leer_secreto TOKEN "Token de GitHub (no se muestra; Enter para repos públicos): "
printf '%s\n' "$TOKEN" | docker run -i "${FLAGS[@]}" -v "$DATOS/repos:/repos" "$IMAGEN" \
  clonar --token-stdin "${OPCIONES[@]}" "${items[@]}"
TOKEN=""
echo "Para escanear:  ./escanear.sh -l   (ver lista)   |   ./escanear.sh -t   (todos)"
