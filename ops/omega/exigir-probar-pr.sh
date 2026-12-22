#!/usr/bin/env bash
# Corta la publicación en desa si el PR que trajo el commit no tiene el check `probar` en verde.
# Uso: exigir-probar-pr.sh <owner/repo> <sha>. Necesita GH_TOKEN con pull-requests y checks de lectura.
set -Eeuo pipefail
repo="$1"
sha="$2"
head="$(gh api "repos/$repo/commits/$sha/pulls" --jq '[.[] | select(.merged_at != null and .base.ref == "desa")][0].head.sha // empty')"
if [[ -z "$head" ]]; then
  echo "::error::$sha llegó a desa sin PR fusionado: la E2E nunca corrió. Abrí un PR a desa." >&2
  exit 2
fi
# Al pasar el PR de borrador a listo `probar` arranca de nuevo: si se fusiona enseguida todavía está en curso.
# Espera hasta 20 min, el tope de `probar`.
for _ in {1..80}; do
  conclusion="$(gh api "repos/$repo/commits/$head/check-runs?check_name=probar&per_page=100" --jq '.check_runs | max_by(.id) | if . == null then "ausente" elif .status != "completed" then "en curso" else .conclusion end')"
  [[ "$conclusion" == "en curso" ]] || break
  echo "probar sigue en curso en el PR ($head); espero."
  sleep "${ESPERA_SEGUNDOS:-15}"
done
if [[ "$conclusion" == ausente ]]; then
  echo "::error::El PR ($head) no tiene el check probar: no se publica imagen." >&2
  exit 2
fi
if [[ "$conclusion" != success ]]; then
  echo "::error::El check probar del PR ($head) terminó en '$conclusion': no se publica imagen." >&2
  exit 2
fi
echo "probar verde en el PR ($head)."
