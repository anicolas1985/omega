#!/usr/bin/env bash
# Ejecutar manualmente en el servidor, como operador con Docker. Nunca desde el Core.
set -Eeuo pipefail
cd "$(dirname "$0")/../.."
root=/var/lib/omega/bases
[[ -d "$root" && -w "$root" ]] || { echo "Prepará $root según docs/BASES_OFFLINE.md" >&2; exit 2; }
exec 9>"$root/.update.lock"
flock -n 9 || { echo "Ya hay una actualización en curso" >&2; exit 2; }
# En desa el Core recibe solo la fecha, nunca el directorio del servidor.
comprobar_pvc() {
  local destino
  destino="$(kubectl -n omega-exec-desa get pvc omega-bases-offline -o 'jsonpath={.status.phase}/{.spec.volumeName}')"
  [[ "$destino" == Bound/omega-bases-offline-desa ]] || { echo "PVC del lote no confirmado en desa" >&2; exit 2; }
}
publicar_fecha() {
  kubectl -n omega-system-desa create configmap omega-lote-offline --from-literal="fecha=$1" --dry-run=client -o yaml |
    kubectl -n omega-system-desa apply -f -
}
informar() {
  local lote fecha
  lote="$(readlink "$root/current")"
  [[ "$lote" =~ ^lote-([0-9]{8}T[0-9]{6}Z)-[a-zA-Z0-9]{8}$ && -s "$root/current/SHA256SUMS" ]] || exit 2
  fecha="$(python3 -c 'import sys,datetime; print(datetime.datetime.strptime(sys.argv[1],"%Y%m%dT%H%M%SZ").strftime("%Y-%m-%dT%H:%M:%SZ"))' "${BASH_REMATCH[1]}")"
  publicar_fecha "$fecha"
}
if [[ "$#" == 1 && "$1" == --informar ]]; then
  comprobar_pvc
  informar
  exit 0
fi
[[ "$#" == 0 ]] || { echo "Uso: $0 [--informar]" >&2; exit 2; }
: "${OMEGA_REGISTRY:?Indicá el registro local, con namespace}"
OMEGA_REGISTRY="$(REGISTRO_VARIABLE="$OMEGA_REGISTRY" bash ops/omega/registro-ci.sh)"
export OMEGA_REGISTRY
stage="$(mktemp -d "$root/lote-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXXXX")"
echo "Preparando $stage. Si falla la verificación, se conserva el lote activo."
images="$(python3 -c 'from omega.engines import enabled_images, TRIVY_PATTERN
from omega import config
import json
images=enabled_images()
for name in ("trivy","osv","grype"):
    if not (TRIVY_PATTERN if name=="trivy" else config.patron_imagen(name)).fullmatch(images[name]):
        raise ValueError(name)
print(json.dumps({name:images[name] for name in ("trivy","osv","grype")}))')"
echo "$images" > "$stage/images.json"
# shellcheck disable=SC2054 # la coma es parte del valor de --tmpfs
safe=(--rm --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev,mode=1777 -e HOME=/tmp)
for motor in trivy grype osv; do
  image="$(python3 -c 'import sys,json; print(json.load(sys.stdin)[sys.argv[1]])' "$motor" <<< "$images")"
  mkdir "$stage/$motor"
  fetch=("${safe[@]}" --user "$(id -u):$(id -g)" -v "$stage/$motor:/data")
  case "$motor" in
    trivy)
      for db in db java-db; do
        docker run "${fetch[@]}" --entrypoint trivy "$image" image "--download-${db}-only" --cache-dir /data --no-progress
        test -s "$stage/trivy/$db/metadata.json"
      done
      test -s "$stage/trivy/db/trivy.db"
      test -s "$stage/trivy/java-db/trivy-java.db"
      target=/opt/trivy-cache ;;
    grype)
      docker run "${fetch[@]}" -e GRYPE_DB_CACHE_DIR=/data --entrypoint grype "$image" db update
      target=/opt/omega-offline/grype ;;
    osv)
      docker run "${fetch[@]}" --entrypoint python3 "$image" /opt/secops/app/tareas/bases_osv.py /data
      target=/opt/omega-offline/osv ;;
  esac
  test -n "$(find "$stage/$motor" -type f -size +0c -print -quit)"
  [[ -z "$(find "$stage/$motor" -type l -print -quit)" ]] || exit 2
  chmod -R a+rX,go-w "$stage/$motor"
  verify=("${safe[@]}" --network none --user 10001:10001 -v "$stage/$motor:$target:ro")
  if [[ "$motor" == trivy ]]; then
    cat > "$stage/sbom.cdx.json" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","name":"omega","version":"1"}},"components":[{"type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}]}
JSON
    chmod 644 "$stage/sbom.cdx.json"
    docker run "${verify[@]}" -v "$stage/sbom.cdx.json:/sbom.cdx.json:ro" --entrypoint trivy "$image" \
      sbom --offline-scan --skip-db-update --skip-java-db-update --skip-version-check --disable-telemetry \
      --cache-dir /opt/trivy-cache --cache-backend memory --format json /sbom.cdx.json | \
      python3 -c 'import json,sys
if not any(r.get("Vulnerabilities") for r in json.load(sys.stdin).get("Results") or []):
    raise SystemExit("Trivy no detectó las vulnerabilidades del SBOM de prueba")'
  else
    docker run "${verify[@]}" -v "$PWD/prueba/repo-demo:/repo:ro" --tmpfs /salida:rw,mode=1777 "$image" "$motor"
  fi
done
(cd "$stage"; find trivy grype osv -type f -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
chmod 755 "$stage"
ln -s "$(basename "$stage")" "$stage.link"
# No dejar publicada una fecha antigua si falla la notificación después del cambio.
if [[ -L "$root/current" ]]; then
  comprobar_pvc
  publicar_fecha ""
  notificar=1
else
  notificar=0
fi
mv -Tf "$stage.link" "$root/current"
echo "Lote activo: $stage"
if [[ "$notificar" == 1 ]]; then
  informar
else
  echo "Una vez instalado el PVC, ejecutá $0 --informar."
fi
