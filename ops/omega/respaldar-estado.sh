#!/usr/bin/env bash
# Respaldo consistente del estado OMEGA v2 (base, resultados, entradas) y prueba de restauración.
# No modifica el PVC: el Core genera la copia con la API de backup de SQLite y la envía por stdout.
set -Eeuo pipefail
umask 077
CTX=k3d-security-lab
[[ "$(hostname -s)" == ganimede ]] || exit 2
k() { kubectl --context "$CTX" "$@"; }
SRC="${1:?Uso: respaldar-estado.sh DIRECTORIO_CON_omega}"
DEST="$HOME/.local/share/omega-backups/v2"
KEEP="${OMEGA_BACKUP_KEEP:-4}"
MIN_FREE_KIB="${OMEGA_BACKUP_MIN_FREE_KIB:-10485760}"
[[ "$KEEP" =~ ^[1-9][0-9]{0,2}$ && "$MIN_FREE_KIB" =~ ^[1-9][0-9]{0,11}$ ]] || { echo "Configuración de retención inválida" >&2; exit 2; }
mkdir -p "$DEST"
exec 9>"$DEST/.backup.lock"
flock -n 9 || { echo "Otro respaldo en curso" >&2; exit 2; }
free_kib() { df -Pk "$1" | awk 'NR==2 {print $4}'; }
[[ "$(free_kib "$DEST")" -ge "$MIN_FREE_KIB" ]] || { echo "Espacio insuficiente para respaldo; no se modifica la retención" >&2; exit 2; }
k -n omega-system rollout status deployment/omega-v2-core --timeout=120s >/dev/null
# Si el despliegue que trae el módulo todavía está en curso, esperar (hasta 20 min) en vez de fallar.
for i in $(seq 1 40); do
  k -n omega-system exec deploy/omega-v2-core -- python3 -c 'import omega.respaldo' 2>/dev/null && break
  [[ $i == 40 ]] && { echo "El Core desplegado no incluye omega.respaldo" >&2; exit 2; }
  echo "Esperando que el Core desplegado incluya el módulo de respaldo ($i/40)…"; sleep 30
done
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
FILE="$DEST/omega-v2-$STAMP.tar.gz"
WORK=""
trap 'rm -f -- "$FILE.parcial"; if [[ -n "$WORK" ]]; then rm -rf -- "$WORK"; fi' EXIT
[[ ! -e "$FILE" && ! -e "$FILE.parcial" ]] || exit 2
# Limitar el archivo temporal al espacio disponible por encima de la reserva.
LIMIT=$(( $(free_kib "$DEST") - MIN_FREE_KIB ))
(( LIMIT > 0 )) || exit 2
( ulimit -f "$LIMIT"; k -n omega-system exec deploy/omega-v2-core -- python3 -m omega.respaldo respaldar > "$FILE.parcial" )
gzip -t "$FILE.parcial"
[[ "$(free_kib "$DEST")" -ge "$MIN_FREE_KIB" ]] || exit 2

# Prueba de restauración en un directorio temporal aislado.
WORK="$(mktemp -d)"
python3 - "$FILE.parcial" "$WORK/restaurado" "$MIN_FREE_KIB" "$DEST" <<'PY'
import sys, tarfile, shutil, os
archive, target, reserve, dest = sys.argv[1:]
reserve = int(reserve) * 1024
with tarfile.open(archive, "r:gz") as tar:
    members = tar.getmembers()
    required = sum(m.size for m in members if m.isfile())
    if shutil.disk_usage(os.path.dirname(target)).free < required + reserve:
        raise SystemExit("Espacio insuficiente para restauración de prueba")
    if shutil.disk_usage(dest).free < reserve:
        raise SystemExit("Reserva de almacenamiento insuficiente")
    tar.extractall(target, members=members, filter="data")
PY
RESULT="$(PYTHONPATH="$SRC" python3 -m omega.respaldo verificar "$WORK/restaurado")" || {
  echo "ERROR: el respaldo no pasa la verificación: $RESULT" >&2; exit 2; }
echo "Restauración verificada: $RESULT"
mv "$FILE.parcial" "$FILE"
( cd "$DEST" && sha256sum "$(basename "$FILE")" > "$(basename "$FILE").sha256" )
( cd "$DEST" && sha256sum -c "$(basename "$FILE").sha256" )
echo "Respaldo: $(basename "$FILE") · $(du -h "$FILE" | cut -f1)"

# Retención: últimos $KEEP respaldos.
ls -1t "$DEST"/omega-v2-*.tar.gz | tail -n +$((KEEP + 1)) | while read -r old; do rm -f -- "$old" "$old.sha256"; done
echo "Respaldos conservados: $(ls -1 "$DEST"/omega-v2-*.tar.gz | wc -l) en $DEST"
