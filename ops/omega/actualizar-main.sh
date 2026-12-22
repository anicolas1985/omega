#!/usr/bin/env bash
# Actualiza el entorno prod con lo último de origin/main. En el servidor: git pull && bash ops/omega/actualizar-main.sh
exec bash "$(dirname "$0")/actualizar-entorno.sh" main "$@"
