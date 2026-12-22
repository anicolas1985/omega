#!/usr/bin/env bash
# Actualiza lo que corre en el servidor con lo último de la rama, después de un `git pull` en este checkout.
#
# Uso (en behemoth, dentro del repositorio):  git pull && bash ops/omega/actualizar-servidor.sh
#
# Argo CD despliega desde GitHub, no desde este checkout: el script exige que el HEAD local sea el mismo commit que
# origin/<rama> (main → prod, desa → desa), fuerza a Argo a releer la rama, sincroniza las Applications de OMEGA que
# siguen esa rama y espera a que queden Synced y Healthy en ese commit. No aplica manifiestos a mano: con selfHeal,
# Argo los revertiría.
#   ESPERA_S=600 (tope de espera en segundos)   KUBE_CONTEXT=<contexto> (por defecto, el actual)
set -Eeuo pipefail

RAIZ="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
CTX="${KUBE_CONTEXT:-$(kubectl config current-context)}"
ESPERA_S="${ESPERA_S:-600}"
k() { kubectl --context "$CTX" "$@"; }

rama="$(git -C "$RAIZ" rev-parse --abbrev-ref HEAD)"
case "$rama" in
  main) entorno=prod; ns_core=omega-system ;;
  desa) entorno=desa; ns_core=omega-system-desa ;;
  *) echo "Rama «$rama»: solo main (prod) o desa (desa) se despliegan. Cambiá de rama con git switch." >&2; exit 2 ;;
esac

git -C "$RAIZ" fetch --quiet origin "$rama"
local_sha="$(git -C "$RAIZ" rev-parse HEAD)"
remoto_sha="$(git -C "$RAIZ" rev-parse "origin/$rama")"
if [[ "$local_sha" != "$remoto_sha" ]]; then
  if git -C "$RAIZ" merge-base --is-ancestor "$local_sha" "$remoto_sha"; then
    echo "Este checkout está atrás de origin/$rama: corré git pull y volvé a ejecutar." >&2
  else
    echo "Este checkout tiene commits que no están en origin/$rama. Argo CD solo ve GitHub: subilos por PR a $rama." >&2
  fi
  exit 2
fi
if [[ -n "$(git -C "$RAIZ" status --porcelain --untracked-files=no)" ]]; then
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
      -p '{"operation":{"initiatedBy":{"username":"actualizar-servidor"},"sync":{}}}' >/dev/null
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
