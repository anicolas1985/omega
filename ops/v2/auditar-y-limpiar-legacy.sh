#!/usr/bin/env bash
# Audita el cutover de OMEGA v2 y elimina solamente recursos legacy de omega-poc.
# Nunca borra el PVC omega-datos, el namespace histórico ni sus backups.
set -Eeuo pipefail

CTX=k3d-security-lab
[[ "$(hostname -s)" == "ganimede" ]] || { echo "Destino no autorizado" >&2; exit 2; }
k() { kubectl --context "$CTX" "$@"; }

echo "== Verificar OMEGA v2 antes de retirar recursos históricos =="
for app in omega-system omega-exec omega-bases; do
  status="$(k -n argocd get application "$app" -o jsonpath='{.status.sync.status}{"|"}{.status.health.status}')"
  [[ "$status" == "Synced|Healthy" ]] || { echo "Argo CD $app: $status (abortar)"; exit 2; }
done
k -n omega-system rollout status deployment/omega-v2-core --timeout=150s
k -n omega-system rollout status deployment/omega-v2-worker --timeout=150s
k -n omega-system get service omega-v2-core >/dev/null
k -n omega-exec get networkpolicy default-deny >/dev/null
k -n omega-system get pvc omega-v2-state >/dev/null

if ! k get namespace omega-poc >/dev/null 2>&1; then
  echo "Namespace omega-poc ausente. No hay runtime histórico para retirar."
  exit 0
fi

[[ "$(k -n omega-poc get pvc omega-datos -o jsonpath='{.status.phase}')" == "Bound" ]] || {
  echo "PVC histórico omega-datos no está Bound; abortar" >&2; exit 2;
}
BACKUP_DIR="$HOME/.local/share/omega-backups"
[[ -d "$BACKUP_DIR" ]] || { echo "No existe carpeta de respaldo" >&2; exit 2; }
found=no
for backup in "$BACKUP_DIR"/omega-datos-pre-v2-*.tar.gz; do
  [[ -f "$backup" && -f "$backup.sha256" ]] || continue
  if sha256sum -c "$backup.sha256" >/dev/null 2>&1 && gzip -t "$backup" >/dev/null 2>&1; then
    found=yes
    echo "Respaldo SHA-256 y gzip verificado: $(basename "$backup")"
    break
  fi
done
[[ "$found" == yes ]] || { echo "Sin respaldo verificable: abortar" >&2; exit 2; }

echo "== Retirar controladores GitOps del runtime anterior =="
# Evitar recreación: eliminar los objetos antiguos sin cascada de PVC.
for app in omega-poc omega-ux-preview omega-v2-runner; do
  if k -n argocd get application "$app" >/dev/null 2>&1; then
    k -n argocd patch application "$app" --type=merge -p '{"metadata":{"finalizers":[]}}' >/dev/null
    k -n argocd delete application "$app" --ignore-not-found=true --wait=true
  fi
done
# Nombres anteriores conocidos; nunca borrar el nuevo ApplicationSet omega-v2-next.
k -n argocd delete applicationset omega-poc omega-ux-preview omega-v2-runner omega-v2 --ignore-not-found=true --wait=true

echo "== Retirar workloads, servicios y permisos obsoletos de omega-poc =="
# omega-poc era el namespace exclusivo de la PoC anterior.
# 'all' NO incluye PVC/Secret; se conserva el volumen para recuperación.
k -n omega-poc delete all --all --ignore-not-found=true --wait=true --timeout=180s
k -n omega-poc delete ingress,networkpolicy --all --ignore-not-found=true --wait=true
k -n omega-poc delete serviceaccount omega-v2-worker --ignore-not-found=true
k -n omega-poc delete role omega-v2-worker --ignore-not-found=true
k -n omega-poc delete rolebinding omega-v2-worker --ignore-not-found=true
k -n omega-poc delete configmap omega-v2-motores --ignore-not-found=true
# Credencial vieja de lectura GHCR; omega-system y omega-exec tienen sus propias copias.
k -n omega-system get secret omega-ghcr >/dev/null
k -n omega-exec get secret omega-ghcr >/dev/null
k -n omega-poc delete secret omega-ghcr --ignore-not-found=true

# Proyectos Argo anteriores: solo eliminarlos cuando ya no tengan consumidores.
for project in omega-poc omega-v2; do
  consumers="$(k -n argocd get applications -o json | python3 -c '
import json,sys
p=sys.argv[1]
obj=json.load(sys.stdin)
print(",".join(x.get("metadata",{}).get("name","") for x in obj.get("items",[])
               if x.get("spec",{}).get("project")==p))
' "$project")"
  if [[ -z "$consumers" ]]; then
    k -n argocd delete appproject "$project" --ignore-not-found=true
  else
    echo "AppProject $project conserva consumidores: $consumers" >&2
    exit 2
  fi
done

echo "== Auditoría final: sin workloads antiguos =="
remaining="$(k -n omega-poc get deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs,pods,services,ingresses -o name --ignore-not-found=true)"
[[ -z "$remaining" ]] || {
  echo "Persisten recursos ejecutables históricos:" >&2
  printf '%s\n' "$remaining" >&2
  exit 2
}
for app in omega-poc omega-ux-preview omega-v2-runner; do
  if k -n argocd get application "$app" >/dev/null 2>&1; then
    echo "La Application histórica sigue activa: $app" >&2
    exit 2
  fi
done
k -n omega-poc get pvc omega-datos
k -n omega-system get deployments
k -n argocd get applications omega-system omega-exec omega-bases
echo "== Auditoría del host: rutas que podrían mostrar interfaces antiguas =="
if command -v ss >/dev/null 2>&1; then
  ss -lntp '( sport = :8080 or sport = :18081 )' || true
fi
if command -v docker >/dev/null 2>&1; then
  docker ps --format '{{.Names}}|{{.Image}}|{{.Ports}}' | grep -i omega || true
fi
if command -v podman >/dev/null 2>&1; then
  podman ps --format '{{.Names}}|{{.Image}}|{{.Ports}}' | grep -i omega || true
fi
systemctl --user list-units --type=service --all --plain --no-legend 'omega*' || true
echo "OK: solo OMEGA v2 ejecutándose; omega-poc contiene únicamente estado archivado."
