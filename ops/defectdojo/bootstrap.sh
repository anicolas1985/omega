#!/usr/bin/env bash
# DefectDojo: namespaces, Secrets fuera de Git y alta de las apps de Argo CD. Idempotente.
# Uso:  ops/defectdojo/bootstrap.sh              (crea todo; la sincronización queda manual)
#       ops/defectdojo/bootstrap.sh --sincronizar (además sincroniza la base y luego DefectDojo)
set -Eeuo pipefail
[[ "$(hostname -s)" == "ganimede" ]] || { echo "Destino distinto de Ganimede" >&2; exit 2; }
CTX=k3d-security-lab
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SINCRONIZAR=no
[[ "${1:-}" == "--sincronizar" ]] && SINCRONIZAR=yes
k() { kubectl --context "$CTX" "$@"; }

command -v kubectl >/dev/null || exit 2
k get nodes --request-timeout=20s >/dev/null
k -n argocd rollout status deployment/argocd-repo-server --timeout=120s
k get storageclass local-path >/dev/null
k get namespace omega-system >/dev/null
DIR="$HOME/.local/share/defectdojo-auth"
openssl verify -purpose sslserver -CAfile "$DIR/ca.crt" -untrusted "$DIR/tls.crt" \
  -verify_hostname defectdojo-django.defectdojo.svc.cluster.local "$DIR/tls.crt"
openssl verify -CAfile "$DIR/ca.crt" -untrusted "$DIR/tls.crt" -verify_ip 127.0.0.1 "$DIR/tls.crt"
openssl verify -CAfile "$DIR/ca.crt" -untrusted "$DIR/tls.crt" -verify_hostname localhost "$DIR/tls.crt"

# Namespaces con las restricciones de Pod Security. La base cumple "restricted"; el chart de
# DefectDojo se exige en "baseline" y se audita contra "restricted" hasta ver que no hay avisos.
k create namespace defectdojo-db --dry-run=client -o yaml | k apply -f - >/dev/null
k label namespace defectdojo-db pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
k create namespace defectdojo --dry-run=client -o yaml | k apply -f - >/dev/null
k label namespace defectdojo pod-security.kubernetes.io/enforce=baseline \
  pod-security.kubernetes.io/audit=restricted pod-security.kubernetes.io/warn=restricted --overwrite >/dev/null
k kustomize "$ROOT/infra/k8s/defectdojo-db" >/dev/null
k kustomize "$ROOT/infra/k8s/defectdojo" >/dev/null

# Secretos: se generan una sola vez, quedan en archivos de lectura exclusiva del usuario y no se imprimen.
k -n defectdojo create secret tls defectdojo-tls --cert="$DIR/tls.crt" --key="$DIR/tls.key" --dry-run=client -o yaml |
  k -n defectdojo apply --server-side -f - >/dev/null
k -n omega-system create configmap omega-dojo-ca --from-file=ca.crt="$DIR/ca.crt" --dry-run=client -o yaml |
  k -n omega-system apply --server-side -f - >/dev/null
# Sin salto de línea final: --from-file lo copia al Secret y PostgreSQL (initdb --pwfile) lee solo la
# primera línea, así que un "\n" sobrante deja a DefectDojo con una contraseña distinta de la de la base.
( umask 077
  mkdir -p "$DIR"
  for f in admin-password db-password valkey-password secret-key aes-key metrics-password; do
    [[ -s "$DIR/$f" ]] || python3 -c 'import secrets,sys; sys.stdout.write(secrets.token_urlsafe(48))' > "$DIR/$f"
    python3 - "$DIR/$f" <<'PY'
import pathlib, sys
ruta = pathlib.Path(sys.argv[1])
texto = ruta.read_text()
if texto != texto.strip():
    ruta.write_text(texto.strip())
PY
  done )

if ! k -n defectdojo-db get secret defectdojo-db-auth >/dev/null 2>&1; then
  k -n defectdojo-db create secret generic defectdojo-db-auth \
    --from-literal=POSTGRES_USER=defectdojo --from-literal=POSTGRES_DB=defectdojo \
    --from-file=POSTGRES_PASSWORD="$DIR/db-password" >/dev/null
  echo "Secret defectdojo-db-auth creado"
fi
if ! k -n defectdojo get secret defectdojo-postgresql-specific >/dev/null 2>&1; then
  k -n defectdojo create secret generic defectdojo-postgresql-specific \
    --from-file=postgresql-password="$DIR/db-password" \
    --from-file=postgresql-postgres-password="$DIR/db-password" >/dev/null
  echo "Secret defectdojo-postgresql-specific creado"
fi
if ! k -n defectdojo get secret defectdojo-valkey-specific >/dev/null 2>&1; then
  k -n defectdojo create secret generic defectdojo-valkey-specific \
    --from-file=valkey-password="$DIR/valkey-password" >/dev/null
  echo "Secret defectdojo-valkey-specific creado"
fi
if ! k -n defectdojo get secret defectdojo >/dev/null 2>&1; then
  k -n defectdojo create secret generic defectdojo \
    --from-file=DD_ADMIN_PASSWORD="$DIR/admin-password" \
    --from-file=DD_SECRET_KEY="$DIR/secret-key" \
    --from-file=DD_CREDENTIAL_AES_256_KEY="$DIR/aes-key" \
    --from-file=METRICS_HTTP_AUTH_PASSWORD="$DIR/metrics-password" >/dev/null
  echo "Secret defectdojo creado; contraseña de admin en $DIR/admin-password (solo lectura del usuario)"
fi

k apply -f "$ROOT/ops/argocd/root.yaml"
k -n argocd patch application omega-root --type=merge -p '{"operation":{"sync":{"prune":false}}}' >/dev/null 2>&1 || true

if [[ "$SINCRONIZAR" != yes ]]; then
  echo "Raíz de Argo CD creada; las apps de DefectDojo quedan sin sincronizar hasta correr con --sincronizar."
  exit 0
fi

esperar() {  # esperar <app>: sincroniza sin prune y espera Synced + Healthy
  local app="$1" phase health sync ok=no
  for _ in $(seq 1 75); do k -n argocd get application "$app" >/dev/null 2>&1 && break; sleep 2; done
  k -n argocd patch application "$app" --type=merge \
    -p '{"operation":{"sync":{"prune":false}}}' >/dev/null
  for _ in $(seq 1 150); do
    phase="$(k -n argocd get application "$app" -o jsonpath='{.status.operationState.phase}')"
    health="$(k -n argocd get application "$app" -o jsonpath='{.status.health.status}')"
    sync="$(k -n argocd get application "$app" -o jsonpath='{.status.sync.status}')"
    [[ "$phase" == Failed || "$phase" == Error ]] && break
    if [[ "$phase" == Succeeded && "$health" == Healthy && "$sync" == Synced ]]; then ok=yes; break; fi
    sleep 4
  done
  if [[ "$ok" != yes ]]; then
    echo "Sincronización de $app fallida (fase=$phase, salud=$health, sync=$sync)" >&2
    k -n argocd get application "$app" -o jsonpath='{range .status.conditions[*]}{.type}{": "}{.message}{"\n"}{end}' >&2 || true
    exit 2
  fi
  echo "$app sincronizada y sana"
}
esperar defectdojo-db
k -n defectdojo-db rollout status statefulset/postgres --timeout=300s
esperar defectdojo
k -n defectdojo get pods
# Acceso local persistente, igual que Argo CD y OMEGA.
"$ROOT/ops/defectdojo/activar-acceso-local.sh"
