#!/usr/bin/env bash
# Lógica común de ops/omega/actualizar-desa.sh y ops/omega/actualizar-main.sh: actualiza lo que corre en el servidor
# con lo último de la rama (desa → entorno desa, main → prod). Uso directo: bash ops/omega/actualizar-entorno.sh desa|main
#
# Argo CD despliega desde GitHub, no desde este checkout: el script despliega el último commit de origin/<rama>. Si
# el checkout está en esa rama, exige que su HEAD sea ese mismo commit (sin commits sin subir ni pull pendiente).
# Fuerza a Argo a releer la rama, sincroniza las Applications de OMEGA que la siguen y espera a que queden Synced y
# Healthy en ese commit. No aplica manifiestos a mano: con selfHeal, Argo los revertiría.
#   ESPERA_S=600 (tope de espera en segundos)   KUBE_CONTEXT=<contexto> (por defecto, el actual)
set -Eeuo pipefail

RAIZ="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
CTX="${KUBE_CONTEXT:-$(kubectl config current-context)}"
ESPERA_S="${ESPERA_S:-600}"
k() { kubectl --context "$CTX" "$@"; }

rama="${1:-}"
case "$rama" in
  main) entorno=prod; ns_core=omega-system ;;
  desa) entorno=desa; ns_core=omega-system-desa ;;
  *) echo "Uso: bash ops/omega/actualizar-desa.sh  o  bash ops/omega/actualizar-main.sh" >&2; exit 2 ;;
esac

git -C "$RAIZ" fetch --quiet origin "$rama"
remoto_sha="$(git -C "$RAIZ" rev-parse "origin/$rama")"
local_sha="$remoto_sha"
actual="$(git -C "$RAIZ" rev-parse --abbrev-ref HEAD)"
[[ "$actual" == "$rama" ]] || echo "Aviso: este checkout está en «$actual»; se despliega origin/$rama (${remoto_sha:0:7})."
if [[ "$actual" == "$rama" && "$(git -C "$RAIZ" rev-parse HEAD)" != "$remoto_sha" ]]; then
  local_sha="$(git -C "$RAIZ" rev-parse HEAD)"
  if git -C "$RAIZ" merge-base --is-ancestor "$local_sha" "$remoto_sha"; then
    echo "Este checkout está atrás de origin/$rama: corré git pull y volvé a ejecutar." >&2
  else
    echo "Este checkout tiene commits que no están en origin/$rama. Argo CD solo ve GitHub: subilos por PR a $rama." >&2
  fi
  exit 2
fi
if [[ "$actual" == "$rama" && -n "$(git -C "$RAIZ" status --porcelain --untracked-files=no)" ]]; then
  echo "Aviso: hay cambios sin commitear en este checkout; no se despliegan." >&2
fi

# Applications de este repositorio que siguen la rama (una sola fuente o varias).
mapfile -t apps < <(k -n argocd get applications -o json | python3 -c '
import json, sys
rama = sys.argv[1]
for app in json.load(sys.stdin)["items"]:
    spec = app["spec"]
    fuentes = spec.get("sources") or [spec.get("source", {})]
    if any(f.get("repoURL", "").rstrip("/").removesuffix(".git").endswith("/omega") and f.get("targetRevision") == rama
           for f in fuentes):
        print(app["metadata"]["name"])
' "$rama")
if (( ${#apps[@]} == 0 )); then
  echo "No hay Applications de Argo CD que sigan $rama en el contexto $CTX." >&2
  exit 2
fi
echo "Entorno $entorno, commit ${local_sha:0:7}: ${apps[*]}"

for app in "${apps[@]}"; do
  k -n argocd annotate application "$app" argocd.argoproj.io/refresh=hard --overwrite >/dev/null
  # Si ya hay una operación en curso, Argo la termina y el selfHeal toma el commit nuevo.
  if [[ "$(k -n argocd get application "$app" -o jsonpath='{.status.operationState.phase}')" != Running ]]; then
    k -n argocd patch application "$app" --type merge \
      -p '{"operation":{"initiatedBy":{"username":"actualizar-entorno"},"sync":{}}}' >/dev/null
  fi
done

limite=$((SECONDS + ESPERA_S))
pendientes=("${apps[@]}")
while (( ${#pendientes[@]} )); do
  siguen=()
  for app in "${pendientes[@]}"; do
    IFS='|' read -r revs sync salud fase <<< "$(k -n argocd get application "$app" \
      -o jsonpath='{.status.sync.revision}{" "}{.status.sync.revisions}{"|"}{.status.sync.status}{"|"}{.status.health.status}{"|"}{.status.operationState.phase}')"
    if [[ "$revs" == *"$local_sha"* && "$sync" == Synced && "$salud" == Healthy && "$fase" != Running ]]; then
      echo "  ✓ $app"
    elif [[ "$fase" == Failed || "$fase" == Error ]]; then
      echo "  ✗ $app: sincronización $fase" >&2
      k -n argocd get application "$app" -o jsonpath='{.status.operationState.message}{"\n"}' >&2
      exit 1
    else
      siguen+=("$app")
    fi
  done
  pendientes=("${siguen[@]}")
  (( ${#pendientes[@]} )) || break
  if (( SECONDS >= limite )); then
    echo "Sin terminar a los ${ESPERA_S}s: ${pendientes[*]} (revisá con kubectl -n argocd get applications)." >&2
    exit 1
  fi
  sleep 5
done

k -n "$ns_core" rollout status deployment/omega-core --timeout=180s
k -n "$ns_core" rollout status deployment/omega-worker --timeout=180s
echo "Listo: $entorno corre ${local_sha:0:7} ($(k -n "$ns_core" get deployment omega-core -o jsonpath='{.spec.template.spec.containers[0].image}' | sed 's/.*@//'))."
