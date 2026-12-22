#!/usr/bin/env bash
# Regenera los archivos generados que se versionan y los publica en la rama actual (#444).
# Los PR no los tocan (ops/omega/sin-generados-en-pr.sh): así dos PR que cambian la API no chocan en ellos y
# `publicar` los deja al día después de cada merge a desa.
# Es de mejor esfuerzo: si la rama avanzó o el push falla, avisa y sigue; la próxima publicación los regenera.
# Uso: regenerar-generados.sh <rama>   (en la raíz del checkout, con credenciales de escritura)
set -Eeuo pipefail
rama="${1:?rama}"
GENERADOS=(docs/api/openapi.json docs/seguridad/inventario-datos-api.md docs/seguridad/inventario-datos-bd.md)
python3 -m omega.openapi todo
if git diff --quiet -- "${GENERADOS[@]}"; then
  echo "Archivos generados al día."
  exit 0
fi
git config user.name "omega-v2-gitops"
git config user.email "github-actions[bot]@users.noreply.github.com"
git add -- "${GENERADOS[@]}"
git commit -q -m "docs: regenerar OpenAPI e inventarios de datos"
if ! git fetch -q origin "refs/heads/$rama:refs/remotes/origin/$rama" \
   || [[ "$(git rev-parse "origin/$rama")" != "$(git rev-parse HEAD~1)" ]]; then
  echo "::warning::$rama avanzó: los archivos generados se regeneran en la próxima publicación."
  exit 0
fi
git push -q origin "HEAD:refs/heads/$rama" || echo "::warning::No se pudo publicar los archivos generados; se reintenta en la próxima publicación."
