#!/usr/bin/env bash
# Copia el repo de prueba incluido en la imagen a /repos/demo/repo-demo y lo deja como repo git.
set -euo pipefail
ORIGEN="${SECOPS_APP:-/opt/secops/app}/prueba/repo-demo"
DESTINO="${SECOPS_REPOS:-/repos}/demo/repo-demo"

rm -rf "$DESTINO"
mkdir -p "$(dirname "$DESTINO")"
cp -r "$ORIGEN" "$DESTINO"
cd "$DESTINO"
git init -q -b main
git add -A
git -c user.name="omega-demo" -c user.email="demo@ejemplo.invalid" -c commit.gpgsign=false \
  commit -q -m "Repo de prueba con fallas puestas a propósito"
echo "Repo de prueba listo: demo/repo-demo (commit $(git rev-parse --short HEAD))"
