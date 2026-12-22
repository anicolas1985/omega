#!/usr/bin/env bash
# Actualiza el entorno desa con lo último de origin/desa. En el servidor: git pull && bash ops/omega/actualizar-desa.sh
exec bash "$(dirname "$0")/actualizar-entorno.sh" desa "$@"
