#!/usr/bin/env bash
# enviar_defectdojo.sh - sube a DefectDojo el último escaneo de cada repo (o uno puntual).
#
# Uso:   export DD_URL="https://defectdojo.tuempresa.com"     (sin barra final)
#        ./enviar_defectdojo.sh --probar                      prueba la conexión y el token
#        ./enviar_defectdojo.sh                               el último escaneo de cada repo
#        ./enviar_defectdojo.sh ~/omega-datos/informes/<repo>/<fecha>_<commit>   un escaneo puntual
# Variables opcionales:
#   DD_TIPO_PRODUCTO     tipo de producto        (def.: "SecOps Repos")
#   DD_ENGAGEMENT        engagement               (def.: "SecOps-AAAA-MM")
#   DD_PREFIJO_PRODUCTO  se antepone al nombre de cada producto (para pruebas, ej. "PRUEBA-")
#   DD_CA_BUNDLE         ruta a la CA interna, si DefectDojo usa certificado propio
#   DD_DRY_RUN=1         muestra qué enviaría, sin enviar nada
# Pide el token de API v2 sin mostrarlo. El token llega solo al contenedor que envía, por stdin.
set -euo pipefail
AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/comun.sh
. "$AQUI/lib/comun.sh"

ayuda() { sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

exigir_no_root
exigir_docker
exigir_imagen
preparar_datos
[ -n "${DD_URL:-}" ] || { ayuda; error "falta DD_URL"; }

ARGS=()
case "${1:-}" in
  "") ARGS+=(/informes) ;;
  --probar) ARGS+=(--probar) ;;
  -h|--help) ayuda; exit 0 ;;
  *)
    destino="$(cd "$1" 2>/dev/null && pwd)" || error "no existe la carpeta $1"
    case "$destino/" in
      "$DATOS/informes/"*) ARGS+=("/informes/${destino#"$DATOS/informes/"}") ;;
      *) error "la carpeta tiene que estar dentro de $DATOS/informes" ;;
    esac ;;
esac

flags_comunes
FLAGS+=(-e DD_URL)
for v in DD_TIPO_PRODUCTO DD_ENGAGEMENT DD_PREFIJO_PRODUCTO DD_DRY_RUN; do
  if [ -n "${!v:-}" ]; then FLAGS+=(-e "$v"); fi
done
if [ -n "${DD_CA_BUNDLE:-}" ]; then
  [ -f "$DD_CA_BUNDLE" ] || error "no existe DD_CA_BUNDLE=$DD_CA_BUNDLE"
  FLAGS+=(-v "$(cd "$(dirname "$DD_CA_BUNDLE")" && pwd)/$(basename "$DD_CA_BUNDLE"):/run/dd-ca.pem:ro" -e DD_CA_BUNDLE=/run/dd-ca.pem)
fi

TOKEN=""
if [ "${DD_DRY_RUN:-0}" != "1" ]; then
  leer_secreto TOKEN "Token de API v2 de DefectDojo (no se muestra): "
  [ -n "$TOKEN" ] || error "no ingresaste el token"
fi
printf '%s\n' "$TOKEN" | docker run -i "${FLAGS[@]}" -v "$DATOS/informes:/informes:ro" "$IMAGEN" \
  enviar --token-stdin "${ARGS[@]}"
