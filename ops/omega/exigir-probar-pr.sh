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
conclusion="$(gh api "repos/$repo/commits/$head/check-runs?check_name=probar&filter=latest" --jq '.check_runs[0].conclusion // "ausente"')"
if [[ "$conclusion" == ausente ]]; then
  echo "::error::No se ve el check probar del PR ($head): falta en el PR o el job no tiene 'checks: read'." >&2
  exit 2
fi
if [[ "$conclusion" != success ]]; then
  echo "::error::El check probar del PR ($head) terminó en '$conclusion': no se publica imagen." >&2
  exit 2
fi
echo "probar verde en el PR ($head)."
