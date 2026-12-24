#!/usr/bin/env bash
# Falla si un PR modifica archivos generados: los regenera `publicar` en desa y editarlos a mano en cada PR
# provoca conflictos de merge entre PR que cambian la API (#444).
# El PR de pase desa -> main siempre los trae (en desa ya están regenerados), así que se saltea.
# Uso: sin-generados-en-pr.sh <rama-base> [<rama-origen>]   (en un checkout con historial; compara contra origin/<rama-base>)
set -Eeuo pipefail
base="${1:?rama base}"
head="${2:-}"
if [[ "$base" == "main" && "$head" == "desa" ]]; then
  echo "PR de pase desa -> main: se saltea el control, desa ya trae los archivos generados regenerados."
  exit 0
fi
GENERADOS=(docs/api/openapi.json docs/seguridad/inventario-datos-api.md docs/seguridad/inventario-datos-bd.md)
tocados="$(git diff --name-only "origin/$base...HEAD" -- "${GENERADOS[@]}")"
if [[ -n "$tocados" ]]; then
  echo "::error::Este PR modifica archivos generados. Quitá esos cambios (git checkout origin/$base -- <archivo>): se regeneran solos al fusionar en $base." >&2
  printf '%s\n' "$tocados" >&2
  exit 1
fi
echo "El PR no modifica archivos generados."
