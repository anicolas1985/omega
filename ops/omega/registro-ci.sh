#!/usr/bin/env bash
# Imprime el registro de imágenes configurado para OMEGA. No hay registro ni namespace por defecto.
# Entradas: REGISTRO_VARIABLE (vars.OMEGA_REGISTRY). Solo escribe el valor en salida estándar.
set -Eeuo pipefail
registro="${REGISTRO_VARIABLE:-}"
if [[ -z "$registro" ]]; then
  echo "Falta OMEGA_REGISTRY. Configurá el host y namespace del registro OCI accesible desde el servidor y Kubernetes." >&2
  exit 2
fi
registro="${registro,,}"
[[ ${#registro} -le 200 && "$registro" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?(/[a-z0-9]+([._-][a-z0-9]+)*)+$ ]] || {
  echo "OMEGA_REGISTRY inválido: debe ser host y espacio de nombres en minúsculas, sin esquema ni barra final" >&2
  exit 2
}
printf '%s\n' "$registro"
