#!/usr/bin/env bash
# Registro del smoke de desa por digest (#439). Un digest propuesto en desa solo cuenta como aprobado si el
# smoke que lo probó terminó en verde: el resultado queda como estado de commit en el commit que introdujo el digest
# en deployment.yaml. Un smoke cancelado, en cola o rojo no deja registro verde.
# Hay dos contextos, que nunca se mezclan al escribir:
#   desa     -> `omega/smoke-desa`: smoke real en el clúster de desa (runner omega).
#   efimero  -> `omega/smoke-efimero`: smoke en un kind desechable de un runner alojado (docs/RUNNER_OMEGA.md).
#   registro-smoke.sh commit <digest>                       -> commit que introdujo el digest (desde el checkout)
#   registro-smoke.sh verde <owner/repo> <digest>           -> 0 si el digest está aprobado; 3 si no
#   registro-smoke.sh consultar <owner/repo> <digest> <desa|efimero>  -> 0 si ESE contexto está en verde; 3 si no
#   registro-smoke.sh registrar <owner/repo> <sha> <digest> <success|failure> [desa|efimero]   (por defecto desa)
# `verde` aprueba solo con `omega/smoke-desa`, salvo que OMEGA_SMOKE_ALTERNATIVO=efimero: entonces también aprueba
# `omega/smoke-efimero`. Cualquier otro valor se ignora (comportamiento original). Al aprobar imprime una línea
# `aprobado-por: <contexto>` en la salida estándar. Con ambos en verde se informa omega/smoke-desa.
# `verde`, `consultar` y `commit` necesitan historial completo; las consultas y `registrar` necesitan GH_TOKEN
# (statuses: write para registrar).
set -Eeuo pipefail
FILE=infra/k8s/omega-system/deployment.yaml
digest_ok() { [[ "$1" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "registro-smoke: digest inválido" >&2; exit 2; }; }
contexto_de() {
  case "${1:-}" in
    desa) echo omega/smoke-desa ;;
    efimero) echo omega/smoke-efimero ;;
    *) echo "registro-smoke: contexto inválido (desa o efimero)" >&2; exit 2 ;;
  esac
}
# Estado más reciente del contexto en el commit, "<state> <description>", o vacío.
estado_en() {
  gh api "repos/$1/commits/$2/statuses?per_page=100" \
    --jq "[.[] | select(.context == \"$3\")][0] | if . == null then \"\" else \"\(.state) \(.description)\" end"
}
commit_de() { git log -1 --format=%H -S"$1" -- "$FILE"; }
case "${1:-}" in
  commit)
    digest_ok "${2:-}"
    commit_de "$2"
    ;;
  verde|consultar)
    orden="$1"; repo="${2:?repo}"; digest="${3:-}"; digest_ok "$digest"
    if [[ "$orden" == consultar ]]; then
      contextos=("$(contexto_de "${4:-}")")
    else
      contextos=(omega/smoke-desa)
      case "${OMEGA_SMOKE_ALTERNATIVO:-}" in
        efimero) contextos+=(omega/smoke-efimero) ;;
        "") ;;
        *) echo "registro-smoke: OMEGA_SMOKE_ALTERNATIVO='${OMEGA_SMOKE_ALTERNATIVO}' no se reconoce; se ignora" >&2 ;;
      esac
    fi
    sha="$(commit_de "$digest")"
    [[ -n "$sha" ]] || { echo "registro-smoke: ningún commit introdujo $digest" >&2; exit 3; }
    vistos=""
    for contexto in "${contextos[@]}"; do
      estado="$(estado_en "$repo" "$sha" "$contexto")"
      if [[ "$estado" == "success digest $digest" ]]; then
        echo "registro-smoke: smoke verde registrado para $digest ($sha)"
        echo "aprobado-por: $contexto"
        exit 0
      fi
      vistos+="$contexto=${estado:-ninguno} "
    done
    echo "registro-smoke: $digest ($sha) sin smoke verde registrado (estado: ${vistos% }); se vuelve a probar" >&2
    exit 3
    ;;
  registrar)
    repo="${2:?repo}"; sha="${3:?sha}"; digest="${4:-}"; estado="${5:-}"; digest_ok "$digest"
    contexto="$(contexto_de "${6:-desa}")"
    [[ "$estado" == success || "$estado" == failure ]] || { echo "registro-smoke: estado inválido" >&2; exit 2; }
    gh api -X POST "repos/$repo/statuses/$sha" -f "state=$estado" -f "context=$contexto" \
      -f "description=digest $digest" >/dev/null
    ;;
  *)
    echo "Uso: $0 commit|verde|consultar|registrar ..." >&2
    exit 2
    ;;
esac
