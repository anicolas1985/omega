#!/usr/bin/env bash
# Registro del smoke de desa por digest (#439). Un digest propuesto en desa solo cuenta como aprobado si el
# smoke-desa que lo probó terminó en verde: el resultado queda como estado de commit `omega/smoke-desa` en el
# commit que introdujo el digest en deployment.yaml. Un smoke cancelado, en cola o rojo no deja registro verde.
#   registro-smoke.sh commit <digest>                       -> commit que introdujo el digest (desde el checkout)
#   registro-smoke.sh verde <owner/repo> <digest>           -> 0 si el smoke de ese digest terminó en verde; 3 si no
#   registro-smoke.sh registrar <owner/repo> <sha> <digest> <success|failure>
# `verde` y `commit` necesitan historial completo; `verde` y `registrar` necesitan GH_TOKEN (statuses: write para registrar).
set -Eeuo pipefail
CONTEXTO=omega/smoke-desa
FILE=infra/k8s/omega-system/deployment.yaml
digest_ok() { [[ "$1" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "registro-smoke: digest inválido" >&2; exit 2; }; }
case "${1:-}" in
  commit)
    digest_ok "${2:-}"
    git log -1 --format=%H -S"$2" -- "$FILE"
    ;;
  verde)
    repo="${2:?repo}"; digest="${3:-}"; digest_ok "$digest"
    sha="$(git log -1 --format=%H -S"$digest" -- "$FILE")"
    [[ -n "$sha" ]] || { echo "registro-smoke: ningún commit introdujo $digest" >&2; exit 3; }
    estado="$(gh api "repos/$repo/commits/$sha/statuses?per_page=100" \
      --jq "[.[] | select(.context == \"$CONTEXTO\")][0] | if . == null then \"\" else \"\(.state) \(.description)\" end")"
    if [[ "$estado" == "success digest $digest" ]]; then
      echo "registro-smoke: smoke verde registrado para $digest ($sha)"
    else
      echo "registro-smoke: $digest ($sha) sin smoke verde registrado (estado: ${estado:-ninguno}); se vuelve a probar" >&2
      exit 3
    fi
    ;;
  registrar)
    repo="${2:?repo}"; sha="${3:?sha}"; digest="${4:-}"; estado="${5:-}"; digest_ok "$digest"
    [[ "$estado" == success || "$estado" == failure ]] || { echo "registro-smoke: estado inválido" >&2; exit 2; }
    gh api -X POST "repos/$repo/statuses/$sha" -f "state=$estado" -f "context=$CONTEXTO" \
      -f "description=digest $digest" >/dev/null
    ;;
  *)
    echo "Uso: $0 commit|verde|registrar ..." >&2
    exit 2
    ;;
esac
