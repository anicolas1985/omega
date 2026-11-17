#!/usr/bin/env bash
# Privado OSS experimental: ejecución explícita solo en el HOST, nunca dentro de Omega.
# No se incorpora al pipeline ni se requiere instalarlo en Ganimede.
set -euo pipefail
umask 077
if [ "${OMEGA_PRIVADO_HABILITADO:-0}" != "1" ]; then
  echo "Privado deshabilitado. Requiere validar previamente salida de red, telemetría y motor." >&2
  echo "Solo después de esa validación, ejecutar con OMEGA_PRIVADO_HABILITADO=1." >&2
  exit 2
fi
if [ "$#" -ne 1 ] || [[ ! "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$ ]]; then
  echo "Uso: bash scripts/privado_oss.sh nombre-repo" >&2; exit 2
fi
command -v privado >/dev/null || { echo "No se encontró Privado CLI." >&2; exit 2; }
command -v docker >/dev/null || { echo "Privado requiere Docker compatible en el host." >&2; exit 2; }
REPOS="${OMEGA_REPOS:-$HOME/omega-servicio/repos}"
DEST_BASE="${OMEGA_PRIVADO_SALIDA:-$HOME/omega-privado-resultados}"
ORIGEN="$REPOS/$1"
if [ ! -d "$ORIGEN" ] || [ -L "$ORIGEN" ]; then
  echo "Repositorio no encontrado o enlace no permitido: $1" >&2; exit 2
fi
TEMP="$(mktemp -d)"
trap 'rm -rf -- "$TEMP"' EXIT
mkdir -p "$TEMP/repo"
cp -a -- "$ORIGEN/." "$TEMP/repo/"
find "$TEMP/repo" -type l -delete
chmod -R u+rwX "$TEMP/repo"
DESTINO="$DEST_BASE/$1/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$DESTINO"
echo "Ejecutando Privado OSS en copia temporal; el motor puede tener comunicaciones propias."
if privado scan "$TEMP/repo" --skip-upload --overwrite >"$DESTINO/privado.log" 2>&1; then
  test -s "$TEMP/repo/.privado/privado.json" || { echo "Sin privado.json; revisar el log protegido." >&2; exit 1; }
  cp -- "$TEMP/repo/.privado/privado.json" "$DESTINO/privado.json"
  echo "Salida local: $DESTINO/privado.json"
else
  echo "Privado falló; consultar log protegido en $DESTINO" >&2
  exit 1
fi
