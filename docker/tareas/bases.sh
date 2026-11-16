#!/usr/bin/env bash
# Baja o actualiza las bases de vulnerabilidades en /bases. Solo baja lo que cambió.
# Termina en 1 si alguna base no se pudo bajar, para que el script del host lo muestre.
set -u
BASES="${SECOPS_BASES:-/bases}"
export TRIVY_CACHE_DIR="$BASES/trivy" GRYPE_DB_CACHE_DIR="$BASES/grype" NO_COLOR=1
# Las descargas temporales van al volumen de bases: la base de Java de Trivy pesa más que el /tmp del contenedor.
export TMPDIR="$BASES/.tmp"
rm -rf "$TMPDIR"
mkdir -p "$TRIVY_CACHE_DIR" "$GRYPE_DB_CACHE_DIR" "$BASES/cache" "$TMPDIR"
FALLO=0

paso() {   # paso "título" comando...
  local titulo="$1" inicio=$SECONDS salida
  shift
  printf '   %-34s ' "$titulo"
  if salida="$("$@" 2>&1)"; then
    echo "OK ($((SECONDS - inicio)) s)"
  else
    echo "FALLÓ"
    FALLO=1
    printf '%s\n' "$salida" | tail -5 | sed 's/^/        /'
  fi
}

VACIO="$(mktemp -d)"
trap 'rm -rf "$VACIO" "$TMPDIR"' EXIT

echo "==> Bases de vulnerabilidades en $BASES"
paso "Trivy: vulnerabilidades"        trivy image --download-db-only --quiet
paso "Trivy: base de Java"            trivy image --download-java-db-only --quiet
paso "Trivy: reglas de IaC"           trivy fs --scanners misconfig --quiet "$VACIO"
paso "Grype: vulnerabilidades"        grype db update
paso "OSV: bases offline"             python3 -I "$(dirname "$0")/bases_osv.py" "$BASES/osv"
# GuardDog: listas de paquetes populares (para nombres parecidos a uno conocido). No es una base de vulnerabilidades
# ni la necesita para revisar el código: si no se puede actualizar, quedan las que trae la imagen y no cuenta como falla.
guarddog pypi list-rules >/dev/null 2>&1 || true

trivy version --format json > "$VACIO/trivy.json" 2>/dev/null
grype db status -o json > "$VACIO/grype.json" 2>/dev/null
cp "$BASES/osv/estado.json" "$VACIO/osv.json" 2>/dev/null
python3 - "$VACIO" "$BASES/bases.json" "$FALLO" <<'PY'
import datetime as dt
import json
import pathlib
import sys

tmp, destino, fallo = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]


def leer(nombre):
    try:
        datos = json.loads((tmp / nombre).read_text())
    except (OSError, ValueError):
        return {}
    return datos if isinstance(datos, dict) else {}


t, g = leer("trivy.json"), leer("grype.json")
vdb, jdb = t.get("VulnerabilityDB") or {}, t.get("JavaDB") or {}
registro = {
    "actualizado_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
    "completo": fallo == "0",
    "trivy_vulnerabilidades": {"version": vdb.get("Version"), "actualizada": vdb.get("UpdatedAt")},
    "trivy_java": {"actualizada": jdb.get("UpdatedAt")},
    "grype": {"construida": g.get("built") or g.get("Built"), "esquema": g.get("schemaVersion") or g.get("SchemaVersion")},
    "osv": leer("osv.json"),
}
destino.write_text(json.dumps(registro, indent=2) + "\n")


def fecha(valor):
    return (valor or "sin dato")[:10]


print(f"\n   Trivy (vulnerabilidades): base del {fecha(registro['trivy_vulnerabilidades']['actualizada'])}")
print(f"   Trivy (Java)            : base del {fecha(registro['trivy_java']['actualizada'])}")
print(f"   Grype                   : base del {fecha(registro['grype']['construida'])}")
osv = registro["osv"].get("ecosistemas") or {}
publicadas = {n: e for n, e in osv.items() if e.get("publicada", True)}
sin_base = [n for n in osv if n not in publicadas]
print(f"   OSV (offline)           : {sum(1 for e in publicadas.values() if e.get('ok'))} de {len(publicadas)} ecosistemas"
      f"{', revisada ' + fecha(registro['osv'].get('revisada')) if registro['osv'] else ''}"
      f"{' (OSV no publica base para ' + ', '.join(sin_base) + ')' if sin_base else ''}")
PY

if [ "$FALLO" -ne 0 ]; then
  echo
  echo "[!] Alguna base no se pudo bajar. Revisá la salida de internet o el proxy y volvé a correr."
  exit 1
fi
echo
echo "Listo. Los escaneos usan estas bases sin volver a bajarlas."
