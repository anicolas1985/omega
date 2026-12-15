#!/usr/bin/env bash
# Operación de OMEGA en Docker local. Uso: docker/omega.sh <comando>
#   estado               Servicios y su salud.
#   iniciar | detener    Arranca o detiene los servicios (los datos se conservan).
#   reiniciar            Aplica cambios de docker/.env.
#   logs [servicio]      Últimas líneas y seguimiento (core, worker o docker-proxy).
#   respaldar [carpeta]  Copia consistente de la base y la evidencia (por defecto docker/respaldos/).
#   verificar ARCHIVO    Comprueba un respaldo (integridad SQLite y huellas).
#   restaurar ARCHIVO    Reemplaza los datos por los de un respaldo. Pide confirmación.
#   actualizar           Reconstruye con el código actual y vuelve a levantar.
#   limpiar              Borra contenedores de motores que hayan quedado de una caída.
#   desinstalar [--borrar-datos]  Baja los servicios; con la opción borra también los volúmenes.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$DIR/.env" ] || { echo "ERROR: falta docker/.env. Ejecutá primero docker/instalar.sh" >&2; exit 1; }
compose() { docker compose --project-directory "$DIR" -f "$DIR/compose.yaml" "$@"; }
imagen() { sed -n 's/^OMEGA_IMAGEN_BACKEND=//p' "$DIR/.env"; }
confirmar() { read -r -p "$1 Escribí SI para continuar: " r; [ "$r" = SI ] || { echo "Cancelado."; exit 1; }; }

case "${1:-ayuda}" in
  estado) compose ps ;;
  iniciar) compose up -d ;;
  detener) compose stop ;;
  reiniciar) compose up -d --force-recreate ;;
  logs) compose logs --tail 200 -f ${2:+"$2"} ;;
  respaldar)
    destino="${2:-$DIR/respaldos}"; mkdir -p "$destino"; chmod 700 "$destino"
    archivo="$destino/omega-$(date +%Y%m%d-%H%M%S).tar.gz"
    compose exec -T core python3 -m omega.respaldo respaldar > "$archivo"
    chmod 600 "$archivo"
    echo "Respaldo: $archivo ($(du -h "$archivo" | cut -f1))"
    echo "Comprobalo con: docker/omega.sh verificar $archivo" ;;
  verificar)
    archivo="$(cd "$(dirname "${2:?Indicá el archivo}")" && pwd)/$(basename "$2")"
    docker run --rm --network none --read-only --tmpfs /tmp:size=4g -v "$archivo:/respaldo.tar.gz:ro" \
      --entrypoint sh "$(imagen)" -c 'mkdir /tmp/r && tar -xzf /respaldo.tar.gz -C /tmp/r && python3 -m omega.respaldo verificar /tmp/r' ;;
  restaurar)
    archivo="$(cd "$(dirname "${2:?Indicá el archivo}")" && pwd)/$(basename "$2")"
    confirmar "Se reemplazarán TODOS los datos actuales de OMEGA por los de $archivo."
    compose stop worker core
    docker run --rm --network none --user 10001:100 -v omega-datos:/datos -v "$archivo:/respaldo.tar.gz:ro" \
      --entrypoint sh "$(imagen)" -c 'set -e; r=/datos/.restaurar; rm -rf "$r"; mkdir "$r"
        tar -xzf /respaldo.tar.gz -C "$r"
        python3 -m omega.respaldo verificar "$r" || { rm -rf "$r"; echo "Respaldo inválido: no se tocó nada" >&2; exit 1; }
        # Los tokens de Ajustes (secretos/) no viajan en el respaldo: se conservan.
        find /datos -mindepth 1 -maxdepth 1 ! -name secretos ! -name .restaurar -exec rm -rf {} +
        rm -f "$r/MANIFIESTO.json"; mv "$r"/* /datos/; rmdir "$r"' \
      || { compose up -d; exit 1; }
    compose up -d
    echo "Restaurado. Revisá: docker/omega.sh estado" ;;
  actualizar) exec "$DIR/instalar.sh" ;;
  limpiar)
    ids="$(docker ps -aq --filter label=app.kubernetes.io/part-of=omega-v2)"
    [ -z "$ids" ] || docker rm -f $ids
    echo "Contenedores de motores retirados. Las carpetas de trabajo las limpia el Worker en 5 minutos." ;;
  desinstalar)
    if [ "${2:-}" = --borrar-datos ]; then
      confirmar "Se borrarán los servicios y los volúmenes omega-datos y omega-exec (evaluaciones, usuarios, evidencia)."
      compose down -v --remove-orphans
    else
      compose down --remove-orphans
      echo "Servicios retirados. Los datos siguen en los volúmenes omega-datos y omega-exec."
    fi ;;
  ayuda|-h|--help) sed -n '2,13p' "$0" ;;
  *) echo "Comando desconocido: $1" >&2; sed -n '2,13p' "$0"; exit 1 ;;
esac
