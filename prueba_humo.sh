#!/usr/bin/env bash
# prueba_humo.sh - prueba una imagen de Omega antes de publicarla.
#
# Uso:   ./prueba_humo.sh IMAGEN [etapa]       (por ejemplo: ./prueba_humo.sh omega:1.0.0)
# Etapas (sin etapa, corre las tres en orden):
#   herramientas   todas las herramientas ejecutan y la imagen no corre como root
#   escaneo        baja las bases y escanea el repo de prueba; exige cobertura completa
#   servicio       levanta Omega en modo servicio y espera a que la web responda
# Trabaja en un volumen de prueba que se borra al final.
# Con HUMO_VOLUMEN=nombre usa ese volumen y no lo borra (para reusar las bases).
# Lo corre el pipeline de GitHub, una etapa por caja; también sirve en cualquier máquina con Docker.
set -euo pipefail
IMAGEN="${1:?Indicá la imagen, por ejemplo: ./prueba_humo.sh omega:1.0.0}"
ETAPA="${2:-todas}"
VOLUMEN="${HUMO_VOLUMEN:-omega-humo-$$}"
SERVICIO="omega-humo-servicio-$$"
FLAGS=(--rm --read-only --tmpfs "/tmp:rw,nosuid,nodev,size=1g" --cap-drop ALL
       --security-opt no-new-privileges --pids-limit 4096 -v "$VOLUMEN:/datos"
       -e SECOPS_REPOS=/datos/repos -e SECOPS_BASES=/datos/bases -e SECOPS_CACHE=/datos/bases/cache
       -e SECOPS_TRABAJO=/datos/trabajo -e SECOPS_INFORMES=/datos/informes)

limpiar() {
  docker rm -f "$SERVICIO" >/dev/null 2>&1 || true
  if [ -z "${HUMO_VOLUMEN:-}" ]; then docker volume rm -f "$VOLUMEN" >/dev/null 2>&1 || true; fi
}
trap limpiar EXIT
falla() { echo "PRUEBA DE HUMO FALLIDA: $*" >&2; exit 1; }

herramientas() {
  echo "==> Herramientas"
  docker run "${FLAGS[@]}" "$IMAGEN" verificar || falla "alguna herramienta no ejecuta"
  local uid
  uid="$(docker run --rm --entrypoint id "$IMAGEN" -u)"
  [ "$uid" != "0" ] || falla "la imagen corre como root"
  echo "Usuario del contenedor: $uid (sin root)"
  echo "==> PII sintética: Presidio real sin acceso a red"
  docker run "${FLAGS[@]}" --network none --entrypoint /opt/secops/venv/presidio/bin/python "$IMAGEN" -c '
import json
import tempfile
from pathlib import Path
from escaner.pii_presidio import configurar, escanear
engine = configurar()
import tldextract
from unittest.mock import patch
assert tldextract.TLDExtract().suffix_list_urls == (), "tldextract intentaría descargar la lista de dominios"
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / "datos.txt").write_text("mail: prueba@example.com\nDNI 12345678\n", encoding="utf-8")
    with patch("requests.sessions.Session.request", side_effect=AssertionError("PII intentó una llamada HTTP")):
        resultado = escanear(root, engine)
    entidades = {item["entidad"] for item in resultado["resultados"]}
    assert "EMAIL_ADDRESS" in entidades, entidades
    assert "AR_DNI" in entidades, entidades
    texto = json.dumps(resultado)
    assert "prueba@example.com" not in texto
    assert "12345678" not in texto
    print("PII sin red: email y DNI detectados sin persistir valores.")
' || falla "Presidio no pudo analizar PII localmente, o filtró datos personales"
}

escaneo() {
  echo "==> Bases de vulnerabilidades"
  docker run "${FLAGS[@]}" "$IMAGEN" bases || falla "no se pudieron bajar las bases"
  echo "==> Escaneo del repo de prueba"
  docker run "${FLAGS[@]}" "$IMAGEN" demo >/dev/null || falla "no se pudo preparar el repo de prueba"
  local salida
  salida="$(docker run "${FLAGS[@]}" "$IMAGEN" escanear /datos/repos/demo/repo-demo \
            --out-base /datos/informes --repo-name repo-demo --sin-kev 2>&1)" || { echo "$salida"; falla "el escaneo terminó con error"; }
  echo "$salida" | grep -E '^\s*\[|Nivel de riesgo|Cobertura' || true
  if echo "$salida" | grep -q "Cobertura INCOMPLETA"; then falla "alguna herramienta no completó el escaneo"; fi
  echo "$salida" | grep -q "Nivel de riesgo" || falla "el escaneo no dejó el resumen"
  # OSV corre con --offline: si la base local no estuviera donde OSV la busca, terminaría "bien" sin encontrar nada
  # en algunos casos. El repo de prueba tiene dependencias npm vulnerables, así que OSV tiene que encontrar algo.
  docker run "${FLAGS[@]}" --entrypoint python3 "$IMAGEN" -c '
import glob, json, sys
ultimo = sorted(glob.glob("/datos/informes/repo-demo/*/hallazgos.json"))[-1]
osv = [h for h in json.load(open(ultimo))["hallazgos"] if "osv-scanner" in h.get("herramientas", [])]
print(f"OSV (offline) encontró {len(osv)} vulnerabilidades en el repo de prueba")
sys.exit(0 if osv else 1)' || falla "OSV no encontró nada en el repo de prueba: revisar su base offline"
  # zizmor y GuardDog tienen que haber corrido de verdad (si no aplican, quedan "omitidos" y la cobertura igual cierra).
  # El repo de prueba trae un workflow con fallas a propósito: zizmor tiene que encontrarlas.
  docker run "${FLAGS[@]}" --entrypoint python3 "$IMAGEN" -c '
import glob, json, sys
carpeta = sorted(glob.glob("/datos/informes/repo-demo/*/hallazgos.json"))[-1].rsplit("/", 1)[0]
estados = {c["nombre"]: c["estado"] for c in json.load(open(carpeta + "/resumen.json"))["carriles"]}
zizmor = [h for h in json.load(open(carpeta + "/hallazgos.json"))["hallazgos"] if "zizmor" in h.get("herramientas", [])]
z, g = estados.get("zizmor"), estados.get("guarddog")
print(f"zizmor: {z}, {len(zizmor)} hallazgos · GuardDog: {g}")
sys.exit(0 if z == "ok" and g == "ok" and zizmor else 1)' \
    || falla "zizmor o GuardDog no corrieron, o zizmor no encontró las fallas del workflow de prueba"
}

servicio() {
  echo "==> Servicio y web"
  docker run -d --name "$SERVICIO" --read-only --tmpfs "/tmp:rw,nosuid,nodev,size=1g" --cap-drop ALL \
    --security-opt no-new-privileges --init -v "$VOLUMEN:/datos" "$IMAGEN" servicio >/dev/null
  for _ in $(seq 1 30); do
    if docker exec "$SERVICIO" python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/salud', timeout=3)" 2>/dev/null; then
      docker exec "$SERVICIO" omega estado
      return 0
    fi
    sleep 2
  done
  docker logs --tail 30 "$SERVICIO" >&2 || true
  falla "la web del servicio no respondió"
}

docker volume create "$VOLUMEN" >/dev/null
case "$ETAPA" in
  herramientas) herramientas ;;
  escaneo) escaneo ;;
  servicio) servicio ;;
  todas) herramientas; escaneo; servicio ;;
  *) falla "etapa desconocida: $ETAPA (herramientas, escaneo, servicio o nada)" ;;
esac
echo; echo "PRUEBA DE HUMO OK ($ETAPA): $IMAGEN"
