#!/usr/bin/env bash
# Imprime el registro de imágenes de OMEGA para un workflow: la variable de repositorio OMEGA_REGISTRY si existe
# y, si no, ghcr.io/<propietario> en minúsculas. Valida el formato con el mismo criterio que omega/config.py.
# Entradas por entorno: REGISTRO_VARIABLE (vars.OMEGA_REGISTRY, puede estar vacía) y REGISTRO_PROPIETARIO
# (github.repository_owner). Solo escribe el valor en la salida estándar; no vuelca el entorno.
set -Eeuo pipefail
registro="${REGISTRO_VARIABLE:-}"
if [[ -z "$registro" ]]; then
  [[ -n "${REGISTRO_PROPIETARIO:-}" ]] || { echo "Falta REGISTRO_PROPIETARIO o REGISTRO_VARIABLE" >&2; exit 2; }
  registro="ghcr.io/${REGISTRO_PROPIETARIO}"
fi
registro="${registro,,}"
[[ ${#registro} -le 200 && "$registro" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?(/[a-z0-9]+([._-][a-z0-9]+)*)+$ ]] || {
  echo "OMEGA_REGISTRY inválido: debe ser host y espacio de nombres en minúsculas, sin esquema ni barra final" >&2
  exit 2
}
printf '%s\n' "$registro"
