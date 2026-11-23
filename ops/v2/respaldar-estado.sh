#!/usr/bin/env bash
# Respaldo consistente del estado OMEGA v2 (base, resultados, entradas) y prueba de restauración.
# No modifica el PVC: el Core genera la copia con la API de backup de SQLite y la envía por stdout.
set -Eeuo pipefail
umask 077
CTX=k3d-security-lab
[[ "$(hostname -s)" == ganimede ]] || exit 2
k() { kubectl --context "$CTX" "$@"; }
SRC="${1:?Uso: respaldar-estado.sh DIRECTORIO_CON_omega_v2}"
DEST="$HOME/.local/share/omega-backups/v2"
KEEP=14
mkdir -p "$DEST"
k -n omega-system rollout status deployment/omega-v2-core --timeout=120s >/dev/null
# Si el despliegue que trae el módulo todavía está en curso, esperar (hasta 20 min) en vez de fallar.
for i in $(seq 1 40); do
  k -n omega-system exec deploy/omega-v2-core -- python3 -c 'import omega_v2.respaldo' 2>/dev/null && break
  [[ $i == 40 ]] && { echo "El Core desplegado no incluye omega_v2.respaldo" >&2; exit 2; }
  echo "Esperando que el Core desplegado incluya el módulo de respaldo ($i/40)…"; sleep 30
done
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
FILE="$DEST/omega-v2-$STAMP.tar.gz"
k -n omega-system exec deploy/omega-v2-core -- python3 -m omega_v2.respaldo respaldar > "$FILE.parcial"
gzip -t "$FILE.parcial"
mv "$FILE.parcial" "$FILE"
( cd "$DEST" && sha256sum "$(basename "$FILE")" > "$(basename "$FILE").sha256" )
echo "Respaldo: $(basename "$FILE") · $(du -h "$FILE" | cut -f1)"

# Prueba de restauración en un directorio temporal aislado.
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
( cd "$DEST" && sha256sum -c "$(basename "$FILE").sha256" >/dev/null )
python3 - "$FILE" "$WORK/restaurado" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as tar:
    tar.extractall(sys.argv[2], filter="data")
PY
RESULT="$(PYTHONPATH="$SRC" python3 -m omega_v2.respaldo verificar "$WORK/restaurado")" || {
  echo "ERROR: el respaldo no pasa la verificación: $RESULT" >&2; exit 2; }
echo "Restauración verificada: $RESULT"

# Retención: últimos $KEEP respaldos.
ls -1t "$DEST"/omega-v2-*.tar.gz | tail -n +$((KEEP + 1)) | while read -r old; do rm -f -- "$old" "$old.sha256"; done
echo "Respaldos conservados: $(ls -1 "$DEST"/omega-v2-*.tar.gz | wc -l) en $DEST"
