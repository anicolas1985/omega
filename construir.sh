#!/usr/bin/env bash
# construir.sh - construye la imagen del escáner con las versiones de versiones.env y la verifica.
#
# Uso:   ./construir.sh              construye (reusa lo que no cambió)
#        ./construir.sh --sin-cache  construye todo de cero
# Si hay proxy, exportá antes HTTPS_PROXY, HTTP_PROXY y NO_PROXY: se pasan al build.
# Si el proxy inspecciona TLS, copiá la CA corporativa (.crt, formato PEM) en la carpeta certs/.
set -euo pipefail
AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/comun.sh
. "$AQUI/lib/comun.sh"

exigir_no_root
exigir_docker

EXTRA=()
case "${1:-}" in
  "") ;;
  --sin-cache) EXTRA+=(--no-cache) ;;
  *) error "opción desconocida: $1 (usá --sin-cache o nada)" ;;
esac

ARGS=(--build-arg "SECOPS_UID=$(id -u)" --build-arg "SECOPS_GID=$(id -g)" --build-arg "OMEGA_VERSION=$VERSION_OMEGA")
while IFS='=' read -r clave valor; do
  case "$clave" in ''|\#*) continue ;; esac
  ARGS+=(--build-arg "$clave=$valor")
done < "$AQUI/versiones.env"
for v in "${VARIABLES_PROXY[@]}"; do
  if [ -n "${!v:-}" ]; then ARGS+=(--build-arg "$v=${!v}"); fi
done

cantidad_ca=$(find "$AQUI/certs" -maxdepth 1 -name '*.crt' | wc -l)
echo "==> Construyendo $IMAGEN (usuario $(id -u):$(id -g), CA corporativas: $cantidad_ca)"
inicio=$SECONDS
docker build "${EXTRA[@]}" "${ARGS[@]}" -t "$IMAGEN" "$AQUI"
echo "==> Build terminado en $(( (SECONDS - inicio) / 60 )) min"

echo "==> Verificando la imagen"
flags_comunes
docker run "${FLAGS[@]}" "$IMAGEN" verificar
uid_contenedor="$(docker run --rm --entrypoint id "$IMAGEN" -u)"
if [ "$uid_contenedor" = "0" ]; then
  error "la imagen corre como root. No la uses: mandá la salida de este build."
fi
echo "Usuario del contenedor: $uid_contenedor (sin root)"
echo
echo "Imagen lista: $IMAGEN ($(docker image inspect -f '{{.Size}}' "$IMAGEN" | awk '{printf "%.1f GB", $1/1e9}'))"
