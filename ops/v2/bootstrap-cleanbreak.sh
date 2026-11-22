#!/usr/bin/env bash
# Bootstrap no destructivo, siempre desde Ganimede mediante runner autorizado.
set -Eeuo pipefail
[[ "$(hostname -s)" == "ganimede" ]] || { echo "Este script solo se ejecuta en Ganimede" >&2; exit 1; }
CTX=k3d-security-lab
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
k() { kubectl --context "$CTX" "$@"; }
command -v kubectl >/dev/null && command -v python3 >/dev/null && command -v gzip >/dev/null || exit 2
k get nodes --request-timeout=20s
k wait nodes --all --for=condition=Ready --timeout=40s
k -n argocd rollout status deployment/argocd-repo-server --timeout=120s
k get crd ciliumnetworkpolicies.cilium.io >/dev/null
k get storageclass local-path >/dev/null
# Sin borrados: siempre se exige un backup legacy verificado, aunque no queden Deployments.
BACKUP_DIR="$HOME/.local/share/omega-backups"
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
k -n omega-poc get secret omega-ghcr >/dev/null
[[ "$(k -n omega-poc get pvc omega-datos -o jsonpath='{.status.phase}')" == "Bound" ]] || {
  echo "PVC histórico omega-datos no Bound: no continuar" >&2; exit 2;
}
FOUND=no
for file in "$BACKUP_DIR"/omega-datos-pre-v2-*.tar.gz; do
  [[ -f "$file" && -f "$file.sha256" ]] || continue
  if sha256sum -c "$file.sha256" >/dev/null && gzip -t "$file"; then
    FOUND=yes; echo "Backup existente verificado: $file"; break
  fi
done
if [[ "$FOUND" != yes ]]; then
  echo "== Respaldo de omega-datos: usando lector read-only =="
  BACKUP_SOURCE=""
  if k -n omega-poc get deployment omega >/dev/null 2>&1; then
    BACKUP_SOURCE="deployment/omega"
  elif k -n omega-poc get deployment omega-ux-preview >/dev/null 2>&1; then
    BACKUP_SOURCE="deployment/omega-ux-preview"
  else
    # El runtime antiguo ya no tiene Deployments. Montar el PVC en un Pod temporal de SOLO LECTURA.
    HELPER="omega-v2-backup-$(date -u +%s)"
    cat <<YAML | k -n omega-poc apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: $HELPER
  namespace: omega-poc
  labels:
    app.kubernetes.io/name: omega-v2-backup
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  imagePullSecrets:
    - name: omega-ghcr
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: backup
      image: ghcr.io/anicolas1985/omega-ux-preview@sha256:b51126ea59c62330e7ed4d2856c8910555bfda564708c251d629c041146056cb
      imagePullPolicy: IfNotPresent
      command: ["sleep","1800"]
      resources:
        requests: {cpu: 50m, memory: 64Mi}
        limits: {cpu: "1", memory: 512Mi}
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: ["ALL"]}
      volumeMounts:
        - name: datos
          mountPath: /datos
          readOnly: true
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: datos
      persistentVolumeClaim: {claimName: omega-datos, readOnly: true}
    - name: tmp
      emptyDir: {sizeLimit: 64Mi}
YAML
    trap 'k -n omega-poc delete pod "$HELPER" --ignore-not-found=true --wait=false >/dev/null 2>&1 || true' EXIT
    k -n omega-poc wait --for=condition=Ready "pod/$HELPER" --timeout=240s || {
      k -n omega-poc describe pod "$HELPER" | tail -50
      exit 2
    }
    BACKUP_SOURCE="pod/$HELPER"
  fi
  umask 077
  BACKUP="$BACKUP_DIR/omega-datos-pre-v2-$(date -u +%Y%m%d%H%M%S).tar.gz"
  DATA_KB="$(k -n omega-poc exec "$BACKUP_SOURCE" -- du -sk /datos | awk 'NR==1 {print $1}')"
  FREE_KB="$(df -Pk "$HOME" | awk 'NR==2 {print $4}')"
  [[ "$DATA_KB" =~ ^[0-9]+$ && "$FREE_KB" =~ ^[0-9]+$ ]] || exit 2
  (( FREE_KB > DATA_KB + 4 * 1024 * 1024 )) || {
    echo "Espacio insuficiente para respaldo sin comprometer Ganimede" >&2; exit 2;
  }
  if ! k -n omega-poc exec "$BACKUP_SOURCE" -- tar -C /datos -cf - . | gzip -1 > "$BACKUP.tmp"; then
    rm -f "$BACKUP.tmp"
    echo "Respaldo falló: no continuar" >&2
    exit 2
  fi
  gzip -t "$BACKUP.tmp"
  tar -tzf "$BACKUP.tmp" >/dev/null
  mv "$BACKUP.tmp" "$BACKUP"
  chmod 600 "$BACKUP"
  sha256sum "$BACKUP" > "$BACKUP.sha256"
  echo "Backup verificado desde $BACKUP_SOURCE: $BACKUP"
  if [[ -n "${HELPER:-}" ]]; then
    k -n omega-poc delete pod "$HELPER" --wait=true --timeout=120s
    trap - EXIT
  fi
fi

echo "== Validaciones de red y manifiestos =="
for folder in omega-system omega-exec omega-bases; do
  k kustomize "$ROOT/infra/k8s/$folder" >/dev/null
done
k -n kube-system get pods -l k8s-app=kube-dns --no-headers | grep -q Running || {
  echo "No se identificó CoreDNS; revisar política antes de desplegar" >&2; exit 2;
}

echo "== Namespaces y credenciales de lectura GHCR =="
for ns in omega-system omega-exec omega-bases; do
  k create namespace "$ns" --dry-run=client -o yaml | k apply -f -
  k label namespace "$ns" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
done
for ns in omega-system omega-exec; do
  k -n omega-poc get secret omega-ghcr -o json | python3 -c '
import json,sys
obj=json.load(sys.stdin)
obj["metadata"]={"name":"omega-ghcr","namespace":sys.argv[1]}
print(json.dumps(obj))
' "$ns" | k -n "$ns" apply -f -
done

echo "== Registrar ApplicationSet GitOps sin prune =="
k apply -f "$ROOT/ops/v2/argocd-applicationset-next.yaml"
for app in omega-exec omega-bases omega-system; do
  ok=no
  for _ in $(seq 1 50); do
    if k -n argocd get application "$app" >/dev/null 2>&1; then ok=yes; break; fi
    sleep 2
  done
  [[ "$ok" == yes ]] || { echo "Application $app no generada" >&2; exit 2; }
  k -n argocd patch application "$app" --type=merge \
    -p '{"operation":{"sync":{"revision":"main","prune":false}}}' >/dev/null
  ok=no
  for _ in $(seq 1 85); do
    phase="$(k -n argocd get application "$app" -o jsonpath='{.status.operationState.phase}')"
    health="$(k -n argocd get application "$app" -o jsonpath='{.status.health.status}')"
    sync="$(k -n argocd get application "$app" -o jsonpath='{.status.sync.status}')"
    [[ "$phase" == Failed || "$phase" == Error ]] && break
    if [[ "$phase" == Succeeded && "$health" == Healthy && "$sync" == Synced ]]; then
      ok=yes; break
    fi
    sleep 4
  done
  [[ "$ok" == yes ]] || {
    k -n argocd get application "$app" -o wide || true
    echo "Argo CD no pudo sincronizar $app" >&2; exit 2;
  }
done
k -n omega-system rollout status deployment/omega-v2-core --timeout=300s
k -n omega-system rollout status deployment/omega-v2-worker --timeout=300s
k -n omega-system get svc omega-v2-core
k -n omega-exec get networkpolicy default-deny
echo "PoC v2 desplegada; legacy y PVC conservados hasta prueba funcional."
