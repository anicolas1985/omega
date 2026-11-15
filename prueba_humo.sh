#!/usr/bin/env bash
# prueba_humo.sh - prueba completa de una imagen de Omega antes de publicarla.
#
# Uso:   ./prueba_humo.sh IMAGEN        (por ejemplo: ./prueba_humo.sh omega:1.0.0)
# Hace, en un volumen de prueba que se borra al final, lo mismo que una instalación nueva:
#   1. verifica las herramientas;   2. baja las bases;   3. escanea el repo de prueba
#   y exige cobertura completa;     4. levanta el servicio y espera a que la web responda.
# Lo corre el pipeline de GitHub en cada cambio; también sirve en cualquier máquina con Docker.
# Con HUMO_VOLUMEN=nombre usa ese volumen y no lo borra al final (el pipeline reusa las bases).
set -euo pipefail
IMAGEN="${1:?Indicá la imagen, por ejemplo: ./prueba_humo.sh omega:1.0.0}"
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

docker volume create "$VOLUMEN" >/dev/null
echo "==> 1. Herramientas"
docker run "${FLAGS[@]}" "$IMAGEN" verificar || falla "alguna herramienta no ejecuta"

echo "==> 2. Bases de vulnerabilidades"
docker run "${FLAGS[@]}" "$IMAGEN" bases || falla "no se pudieron bajar las bases"

echo "==> 3. Escaneo del repo de prueba"
docker run "${FLAGS[@]}" "$IMAGEN" demo >/dev/null || falla "no se pudo preparar el repo de prueba"
salida="$(docker run "${FLAGS[@]}" "$IMAGEN" escanear /datos/repos/demo/repo-demo \
          --out-base /datos/informes --repo-name repo-demo --sin-kev 2>&1)" || { echo "$salida"; falla "el escaneo terminó con error"; }
echo "$salida" | grep -E '^\s*\[|Nivel de riesgo|Cobertura' || true
if echo "$salida" | grep -q "Cobertura INCOMPLETA"; then falla "alguna herramienta no completó el escaneo"; fi
echo "$salida" | grep -q "Nivel de riesgo" || falla "el escaneo no dejó el resumen"

echo "==> 4. Servicio y web"
docker run -d --name "$SERVICIO" --read-only --tmpfs "/tmp:rw,nosuid,nodev,size=1g" --cap-drop ALL \
  --security-opt no-new-privileges --init -v "$VOLUMEN:/datos" "$IMAGEN" servicio >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$SERVICIO" python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/salud', timeout=3)" 2>/dev/null; then
    docker exec "$SERVICIO" omega estado
    echo; echo "PRUEBA DE HUMO OK: $IMAGEN"
    exit 0
  fi
  sleep 2
done
docker logs --tail 30 "$SERVICIO" >&2 || true
falla "la web del servicio no respondió"
