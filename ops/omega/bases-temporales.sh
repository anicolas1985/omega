#!/usr/bin/env bash
# Baja la base de Trivy, Grype u OSV a <dir>/<motor> con la imagen indicada, para runners sin el lote del servidor.
# Uso: bases-temporales.sh <imagen> trivy|grype|osv <dir>. Solo este paso tiene red; los scanners siguen sin ella.
set -Eeuo pipefail
imagen="$1" motor="$2" dir="$3"
mkdir -p "$dir/$motor"
# shellcheck disable=SC2054 # la coma es parte del valor de --tmpfs
safe=(--rm --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev,mode=1777
      -e HOME=/tmp --user "$(id -u):$(id -g)" -v "$dir/$motor:/data")
case "$motor" in
  trivy) for db in db java-db; do
           docker run "${safe[@]}" --entrypoint trivy "$imagen" image "--download-${db}-only" --cache-dir /data --no-progress
         done ;;
  grype) docker run "${safe[@]}" -e GRYPE_DB_CACHE_DIR=/data --entrypoint grype "$imagen" db update ;;
  osv) docker run "${safe[@]}" --entrypoint python3 "$imagen" /opt/secops/app/tareas/bases_osv.py /data ;;
  *) echo "Motor sin base: $motor" >&2; exit 2 ;;
esac
test -n "$(find "$dir/$motor" -type f -size +0c -print -quit)"
[[ -z "$(find "$dir/$motor" -type l -print -quit)" ]]
chmod -R a+rX,go-w "$dir/$motor"
du -sh "$dir/$motor"
