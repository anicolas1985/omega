#!/usr/bin/env bash
# Ejecutar desde el HOST, nunca desde el contenedor OMEGA.
# Privado CLI lanza su propio motor mediante Docker/Podman.
set -euo pipefail
umask 077
if [ "$#" -ne 1 ] || [[ ! "$1" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "Uso: bash scripts/privado_oss.sh dueño/repo" >&2; exit 2
fi
command -v privado >/dev/null || { echo "Falta Privado CLI (instalar desde Privado-Inc/privado-cli)." >&2; exit 2; }
command -v docker >/dev/null || { echo "Privado requiere Docker compatible en el host." >&2; exit 2; }
DATOS="${OMEGA_DATOS:-$HOME/omega-datos}"
ORIGEN="$DATOS/repos/$1"
[ -d "$ORIGEN" ] || { echo "Repo no encontrado: $1" >&2; exit 2; }
TEMP="$(mktemp -d)"
trap 'rm -rf -- "$TEMP"' EXIT
mkdir -p "$TEMP/repo"
cp -a -- "$ORIGEN/." "$TEMP/repo/"
# No seguir enlaces hacia rutas externas al repositorio.
find "$TEMP/repo" -type l -delete
chmod -R u+rwX "$TEMP/repo"
DESTINO="$DATOS/informes/privado-oss/$1/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$DESTINO"
echo "Ejecutando Privado OSS local y sin subida de resultados..."
if privado scan "$TEMP/repo" --skip-upload --overwrite >"$DESTINO/privado.log" 2>&1; then
  test -s "$TEMP/repo/.privado/privado.json" || { echo "No se generó privado.json; revisar log." >&2; exit 1; }
  cp -- "$TEMP/repo/.privado/privado.json" "$DESTINO/privado.json"
  echo "Resultado: $DESTINO/privado.json"
else
  echo "Privado falló; revisar $DESTINO/privado.log" >&2
  exit 1
fi
