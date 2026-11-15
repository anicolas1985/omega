# Funciones comunes de los scripts del host. Se carga con: . "$AQUI/lib/comun.sh"
# shellcheck shell=bash

VERSION_OMEGA="$(tr -d '[:space:]' < "$AQUI/VERSION")"
IMAGEN="${OMEGA_IMAGEN:-omega:$VERSION_OMEGA}"
DATOS="${OMEGA_DATOS:-$HOME/omega-datos}"
MEMORIA="${OMEGA_MEMORIA:-6g}"
CPUS="${OMEGA_CPUS:-$(nproc 2>/dev/null || echo 2)}"
VARIABLES_PROXY=(HTTPS_PROXY HTTP_PROXY NO_PROXY https_proxy http_proxy no_proxy)

error() { echo "ERROR: $*" >&2; exit 2; }

exigir_no_root() {
  if [ "$(id -u)" -eq 0 ]; then
    error "no corras este script con sudo ni como root. Usá tu usuario común (el que está en el grupo docker)."
  fi
}

exigir_docker() {
  command -v docker >/dev/null 2>&1 || error "no está instalado Docker (ver el paso 1 de la guía)."
  if ! docker info >/dev/null 2>&1; then
    error "Docker no responde para tu usuario. Si recién te agregaste al grupo docker, cerrá la sesión y volvé a entrar."
  fi
}

exigir_imagen() {
  docker image inspect "$IMAGEN" >/dev/null 2>&1 || error "no existe la imagen $IMAGEN: corré primero ./construir.sh"
  local uid_imagen
  uid_imagen="$(docker image inspect -f '{{ index .Config.Labels "omega.uid" }}' "$IMAGEN" 2>/dev/null)"
  if [ -n "$uid_imagen" ] && [ "$uid_imagen" != "$(id -u)" ]; then
    error "la imagen se construyó para el usuario $uid_imagen y vos sos $(id -u). Volvé a correr ./construir.sh con tu usuario."
  fi
}

preparar_datos() {
  mkdir -p "$DATOS/repos" "$DATOS/bases" "$DATOS/trabajo" "$DATOS/informes" "$DATOS/config" \
           "$DATOS/historial/logs" "$DATOS/secretos"
  chmod 700 "$DATOS" "$DATOS/secretos"
}

# Arma en FLAGS las opciones de aislamiento comunes a todas las tareas.
flags_comunes() {
  FLAGS=(
    --rm
    --read-only
    --tmpfs "/tmp:rw,nosuid,nodev,size=1g"
    --cap-drop ALL
    --security-opt no-new-privileges
    --pids-limit 4096
    --memory "$MEMORIA"
    --cpus "$CPUS"
    --user "$(id -u):$(id -g)"
  )
  local v
  for v in "${VARIABLES_PROXY[@]}"; do
    if [ -n "${!v:-}" ]; then FLAGS+=(-e "$v"); fi
  done
}

# Lee un secreto sin mostrarlo en pantalla. Uso: leer_secreto VARIABLE "Texto de la pregunta"
leer_secreto() {
  local __valor=""
  if [ -t 0 ]; then
    read -rsp "$2" __valor
    echo
  else
    IFS= read -r __valor || true
  fi
  printf -v "$1" '%s' "$__valor"
}
