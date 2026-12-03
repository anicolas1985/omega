#!/usr/bin/env bash
# Respaldo consistente del estado OMEGA v2 (base, resultados, entradas) y prueba de restauración.
# No modifica el PVC: el Core genera la copia con la API de backup de SQLite y la envía por stdout.
set -Eeuo pipefail
umask 077
CTX=k3d-security-lab
[[ "$(hostname -s)" == ganimede ]] || exit 2
k() { kubectl --context "$CTX" "$@"; }
SRC="${1:?Uso: respaldar-estado.sh DIRECTORIO_CON_omega}"
DEST="${OMEGA_BACKUP_DEST:-$HOME/.local/share/omega-backups/v2}"
RESTORE_ROOT="${OMEGA_BACKUP_RESTORE_DIR:-$DEST}"
KEEP="${OMEGA_BACKUP_KEEP:-4}"
MIN_FREE_KIB="${OMEGA_BACKUP_MIN_FREE_KIB:-10485760}"
[[ "$KEEP" =~ ^[1-9][0-9]{0,2}$ && "$MIN_FREE_KIB" =~ ^[1-9][0-9]{0,11}$ ]] || { echo "Configuración de retención inválida" >&2; exit 2; }
mkdir -p -- "$DEST"
[[ -d "$RESTORE_ROOT" && -w "$RESTORE_ROOT" ]] || {
  echo "El directorio de restauración debe existir y permitir escritura al runner" >&2; exit 2; }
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
[[ ! -e "$FILE" && ! -e "$FILE.parcial" && ! -e "$FILE.sha256" && ! -e "$FILE.verified" ]] || exit 2
trap 'rm -f -- "$FILE.parcial" "$FILE.sha256.parcial" "$FILE.verified.parcial"; if [[ -n "$WORK" ]]; then rm -rf -- "$WORK"; fi' EXIT
# Limitar el archivo temporal al espacio disponible por encima de la reserva.
LIMIT=$(( $(free_kib "$DEST") - MIN_FREE_KIB ))
(( LIMIT > 0 )) || exit 2
( ulimit -f "$LIMIT"; k -n omega-system exec deploy/omega-v2-core -- python3 -m omega.respaldo respaldar > "$FILE.parcial" )
gzip -t "$FILE.parcial"
[[ "$(free_kib "$DEST")" -ge "$MIN_FREE_KIB" ]] || exit 2

# Prueba de restauración en un directorio temporal aislado.
WORK="$(mktemp -d -- "$RESTORE_ROOT/.restore-test.XXXXXXXX")"
python3 - "$FILE.parcial" "$WORK/restaurado" "$MIN_FREE_KIB" "$DEST" <<'PY'
import sys, tarfile, shutil, os
archive, target, reserve, dest = sys.argv[1:]
reserve = int(reserve) * 1024
mib = 1024 ** 2
with tarfile.open(archive, "r:gz") as tar:
    members = tar.getmembers()
    required = sum(m.size for m in members if m.isfile())
    restore_free = shutil.disk_usage(os.path.dirname(target)).free
    backup_free = shutil.disk_usage(dest).free
    print(f"Espacio para restaurar: {restore_free / mib:.1f} MiB libres, "
          f"{required / mib:.1f} MiB para extraer y {reserve / mib:.1f} MiB de reserva")
    print(f"Espacio libre en el destino del respaldo: {backup_free / mib:.1f} MiB")
    if restore_free < required + reserve:
        raise SystemExit("Espacio insuficiente para restauración de prueba")
    if backup_free < reserve:
        raise SystemExit("Reserva de almacenamiento insuficiente")
    tar.extractall(target, members=members, filter="data")
PY
RESULT="$(PYTHONPATH="$SRC" python3 -m omega.respaldo verificar "$WORK/restaurado")" || {
  echo "ERROR: el respaldo no pasa la verificación: $RESULT" >&2; exit 2; }
echo "Restauración verificada: $RESULT"
HASH="$(sha256sum "$FILE.parcial" | awk '{print $1}')"
printf '%s  %s\n' "$HASH" "$(basename "$FILE")" > "$FILE.sha256.parcial"
printf '%s\n' "$HASH" > "$FILE.verified.parcial"
mv "$FILE.parcial" "$FILE"
mv "$FILE.sha256.parcial" "$FILE.sha256"
( cd "$DEST" && sha256sum -c "$(basename "$FILE").sha256" )
mv "$FILE.verified.parcial" "$FILE.verified"
rm -rf -- "$WORK"
WORK=""
echo "Respaldo: $(basename "$FILE") · $(du -h "$FILE" | cut -f1)"

# Retención solo de copias verificadas por esta versión. Las anteriores se conservan.
# Nunca eliminar una copia si su marca no coincide con el checksum registrado.
python3 - "$DEST" "$KEEP" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
keep = int(sys.argv[2])
verified = []
for archive in sorted(root.glob("omega-v2-*.tar.gz"), reverse=True):
    checksum = Path(str(archive) + ".sha256")
    marker = Path(str(archive) + ".verified")
    if not checksum.is_file() or not marker.is_file():
        continue
    fields = checksum.read_text().split()
    if len(fields) == 2 and fields[1] == archive.name and fields[0] == marker.read_text().strip():
        verified.append(archive)
for archive in verified[keep:]:
    archive.unlink()
    Path(str(archive) + ".sha256").unlink()
    Path(str(archive) + ".verified").unlink()
print(f"Respaldos verificados registrados y conservados: {min(len(verified), keep)}")
print("Respaldos anteriores sin marca de verificación: conservados")
PY
