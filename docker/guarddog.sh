#!/bin/sh
# Lanzador de GuardDog dentro de la imagen de Omega.
# - Sus listas de paquetes populares van a la carpeta de bases (el resto de la imagen es de solo lectura). La primera
#   vez se copian las que trae el paquete; GuardDog las renueva solo cuando tienen más de 30 días.
# - Al revisar ("scan") usa el sandbox del kernel (Landlock) si el sistema lo tiene. Si no lo tiene, corre sin él y lo
#   avisa: GuardDog no ejecuta el código que revisa, y el contenedor de Omega ya corre sin root, sin privilegios
#   y con el disco de solo lectura.
set -eu
V=/opt/secops/venv/guarddog/bin
if [ -z "${GUARDDOG_TOP_PACKAGES_CACHE_LOCATION:-}" ]; then
  GUARDDOG_TOP_PACKAGES_CACHE_LOCATION="${SECOPS_BASES:-/bases}/guarddog"
  export GUARDDOG_TOP_PACKAGES_CACHE_LOCATION
fi
if mkdir -p "$GUARDDOG_TOP_PACKAGES_CACHE_LOCATION" 2>/dev/null && [ -z "$(ls -A "$GUARDDOG_TOP_PACKAGES_CACHE_LOCATION")" ]; then
  incluidas="$("$V/python" -c 'import guarddog, os; print(os.path.join(os.path.dirname(guarddog.__file__), "analyzer", "metadata", "resources"))')"
  cp "$incluidas"/* "$GUARDDOG_TOP_PACKAGES_CACHE_LOCATION"/ 2>/dev/null || true
fi
if [ "${2:-}" = "scan" ]; then
  if "$V/python" -c 'import sys; from guarddog.sandbox import is_available; sys.exit(0 if is_available() else 1)' 2>/dev/null; then
    exec "$V/guarddog" "$@" --sandbox
  fi
  echo "Aviso: este sistema no ofrece Landlock; GuardDog revisa sin su sandbox (el contenedor de Omega sigue aislado)" >&2
  exec "$V/guarddog" "$@" --no-sandbox
fi
exec "$V/guarddog" "$@"
