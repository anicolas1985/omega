#!/usr/bin/env bash
# Instala OMEGA en un Docker local: verifica requisitos, genera docker/.env y la contraseña inicial,
# construye la imagen del backend, descarga las imágenes de los motores y levanta los servicios.
# Se puede repetir: no pisa .env ni la contraseña ya generados.
#
# Uso: docker/instalar.sh [--puerto N] [--escucha IP] [--sin-motores] [--no-iniciar]
#   GHCR_USUARIO y GHCR_TOKEN (read:packages) evitan la pregunta si las imágenes de ghcr.io son privadas.
set -euo pipefail

falla() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
falla "Docker Compose no es un método de instalación admitido. Argo CD es obligatorio. Instalá Argo CD en el clúster de destino y desplegá OMEGA mediante ops/argocd/root.yaml."

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RAIZ="$(cd "$DIR/.." && pwd)"
ENV_FILE="$DIR/.env"
SECRETOS="$DIR/secretos"
PUERTO=8080
ESCUCHA=127.0.0.1
MOTORES=1
INICIAR=1

paso() { printf '\n==> %s\n' "$*"; }
aviso() { printf 'AVISO: %s\n' "$*" >&2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --puerto) PUERTO="${2:?Falta el número de puerto}"; shift 2 ;;
    --escucha) ESCUCHA="${2:?Falta la IP}"; shift 2 ;;
    --sin-motores) MOTORES=0; shift ;;
    --no-iniciar) INICIAR=0; shift ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) falla "Opción desconocida: $1 (usá --help)" ;;
  esac
done
[[ "$PUERTO" =~ ^[0-9]{1,5}$ ]] && [ "$PUERTO" -ge 1 ] && [ "$PUERTO" -le 65535 ] || falla "Puerto inválido: $PUERTO"
[[ "$ESCUCHA" =~ ^[0-9a-fA-F:.]+$ ]] || falla "IP de escucha inválida: $ESCUCHA"

paso "Verificando requisitos"
command -v docker >/dev/null || falla "No encuentro el comando docker. Instalá Docker Engine 26+ o Docker Desktop."
docker info >/dev/null 2>&1 || falla "Docker no responde. Arrancá el servicio o Docker Desktop y verificá que tu usuario pueda usarlo (grupo docker)."
docker compose version >/dev/null 2>&1 || falla "Falta Docker Compose v2 (docker compose). Instalá el plugin docker-compose-plugin."
API="$(docker version --format '{{.Server.APIVersion}}')"
mayor="${API%%.*}"; menor="${API#*.}"; menor="${menor%%.*}"
if [ "$mayor" -lt 1 ] || { [ "$mayor" -eq 1 ] && [ "$menor" -lt 45 ]; }; then
  falla "Docker Engine $(docker version --format '{{.Server.Version}}') ofrece la API $API; OMEGA necesita la 1.45 (Engine 26) o posterior."
fi
echo "Docker $(docker version --format '{{.Server.Version}}') (API $API) y $(docker compose version --short 2>/dev/null || echo 'Compose v2')"
if [ "$(docker info --format '{{.OSType}}')" != "linux" ]; then
  falla "Docker debe correr contenedores Linux."
fi
mem_gib=$(( $(docker info --format '{{.MemTotal}}') / 1024 / 1024 / 1024 ))
[ "$mem_gib" -ge 6 ] || aviso "Docker tiene ${mem_gib} GiB de RAM. Recomendado: 8 GiB o más. Bajá OMEGA_MAX_MOTORES a 1 en docker/.env si falla por memoria."
root_dir="$(docker info --format '{{.DockerRootDir}}')"
if libre_kib=$(df -Pk "$root_dir" 2>/dev/null | awk 'NR==2{print $4}') && [ -n "$libre_kib" ]; then
  [ "$libre_kib" -ge $((30 * 1024 * 1024)) ] || aviso "Quedan $((libre_kib / 1024 / 1024)) GiB libres en $root_dir. Las imágenes de los motores ocupan unos 15-20 GiB."
fi

paso "Configuración (docker/.env)"
VERSION="$(git -C "$RAIZ" rev-parse --short=12 HEAD 2>/dev/null || date +%Y%m%d%H%M)"
if [ -n "$(git -C "$RAIZ" status --porcelain -- omega Dockerfile 2>/dev/null)" ]; then
  VERSION="$VERSION-modificado"
fi
SOCKET=/var/run/docker.sock
case "${DOCKER_HOST:-}" in unix://*) SOCKET="${DOCKER_HOST#unix://}" ;; esac
if [ ! -f "$ENV_FILE" ]; then
  umask 077
  cat > "$ENV_FILE" <<EOF
# Generado por docker/instalar.sh. Editalo y aplicá con: docker/omega.sh reiniciar
OMEGA_VERSION=$VERSION
OMEGA_IMAGEN_BACKEND=omega-v2-backend:$VERSION
# Acceso: 127.0.0.1 = solo esta máquina. Para la red, poné HTTPS delante y ver README.
OMEGA_ESCUCHA=$ESCUCHA
OMEGA_PUERTO=$PUERTO
OMEGA_PERFIL=local
OMEGA_COOKIE_SEGURA=0
OMEGA_HOST_PUBLICO=
OMEGA_GITLAB_HOST=gitlab.com
# Capacidad: evaluaciones a la vez y motores por evaluación, y límites de cada motor.
OMEGA_MAX_EVALUACIONES=1
OMEGA_MAX_MOTORES=2
OMEGA_MOTOR_MEMORIA_MIB=3072
OMEGA_MOTOR_CPUS=2
OMEGA_CORE_MEMORIA=2g
OMEGA_DOCKER_SOCKET=$SOCKET
EOF
  umask 022
  echo "Creado $ENV_FILE"
else
  # Una reinstalación usa el código actual: solo se actualiza la versión y la etiqueta de la imagen.
  sed -i.bak -e "s|^OMEGA_VERSION=.*|OMEGA_VERSION=$VERSION|" \
             -e "s|^OMEGA_IMAGEN_BACKEND=omega-v2-backend:.*|OMEGA_IMAGEN_BACKEND=omega-v2-backend:$VERSION|" "$ENV_FILE"
  rm -f "$ENV_FILE.bak"
  echo "Se conserva $ENV_FILE (versión actualizada a $VERSION)"
fi
IMAGEN="$(sed -n 's/^OMEGA_IMAGEN_BACKEND=//p' "$ENV_FILE")"

paso "Contraseña inicial del administrador"
mkdir -p "$SECRETOS"; chmod 700 "$SECRETOS"
if [ ! -s "$SECRETOS/admin-password" ]; then
  # Sin pipefail solo en esta tubería: cuando head corta tras 24 caracteres, tr recibe SIGPIPE y termina con 141,
  # y con «set -o pipefail» ese código hacía salir al instalador sin ningún mensaje.
  ( set +o pipefail; umask 077; LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24 > "$SECRETOS/admin-password" )
  [ "$(wc -c < "$SECRETOS/admin-password")" -ge 12 ] || falla "No se pudo generar la contraseña inicial del administrador."
  echo "Generada en docker/secretos/admin-password"
else
  echo "Se conserva docker/secretos/admin-password"
fi
# El Core corre como uid 10001: el archivo es legible, pero la carpeta 0700 lo protege en el host.
chmod 444 "$SECRETOS/admin-password"

paso "Construyendo la imagen del backend ($IMAGEN)"
docker build --pull -t "$IMAGEN" --build-arg "OMEGA_BUILD_SHA=$VERSION" "$RAIZ"

if [ "$MOTORES" = 1 ]; then
  paso "Descargando las imágenes de los motores"
  IMAGENES=()
  while IFS= read -r linea; do [ -n "$linea" ] && IMAGENES+=("$linea"); done \
    < <(docker run --rm --network none -e OMEGA_EJECUTOR=docker "$IMAGEN" omega.ejecutor_docker imagenes)
  [ "${#IMAGENES[@]}" -gt 0 ] || falla "No se pudo obtener la lista de imágenes de los motores."
  login_hecho=0
  for img in "${IMAGENES[@]}"; do
    if docker image inspect "$img" >/dev/null 2>&1; then
      echo "Ya está: ${img%%@*}"; continue
    fi
    echo "Descargando ${img%%@*}"
    if ! docker pull -q "$img" >/dev/null 2>&1; then
      if [ "$login_hecho" = 0 ] && [[ "$img" == ghcr.io/* ]]; then
        echo "ghcr.io pide credenciales. Necesitás un token de GitHub con permiso read:packages."
        usuario="${GHCR_USUARIO:-}"; token="${GHCR_TOKEN:-}"
        [ -n "$usuario" ] || read -r -p "Usuario de GitHub: " usuario
        [ -n "$token" ] || { read -r -s -p "Token (no se muestra): " token; echo; }
        printf '%s' "$token" | docker login ghcr.io -u "$usuario" --password-stdin >/dev/null \
          || falla "docker login ghcr.io falló: revisá el usuario y que el token tenga read:packages."
        unset token; login_hecho=1
      fi
      docker pull -q "$img" >/dev/null || falla "No se pudo descargar $img"
    fi
  done
else
  aviso "Se omitió la descarga de motores (--sin-motores): las evaluaciones fallarán hasta descargarlas."
fi

if [ "$INICIAR" = 0 ]; then
  paso "Listo. Para arrancar: docker/omega.sh iniciar"
  exit 0
fi

paso "Levantando OMEGA"
docker compose --project-directory "$DIR" -f "$DIR/compose.yaml" up -d --remove-orphans
echo -n "Esperando al Core"
for _ in $(seq 1 60); do
  estado="$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose --project-directory "$DIR" -f "$DIR/compose.yaml" ps -q core)" 2>/dev/null || true)"
  [ "$estado" = healthy ] && break
  echo -n "."; sleep 3
done
echo
[ "${estado:-}" = healthy ] || falla "El Core no quedó sano. Revisá: docker/omega.sh logs core"
sleep 5
docker compose --project-directory "$DIR" -f "$DIR/compose.yaml" ps

host="$ESCUCHA"; [ "$host" = 0.0.0.0 ] && host=localhost
cat <<EOF

OMEGA está funcionando en http://$host:$(sed -n 's/^OMEGA_PUERTO=//p' "$ENV_FILE")
Usuario: admin
Contraseña: está en docker/secretos/admin-password (cat docker/secretos/admin-password)
OMEGA te pide cambiar la contraseña en el primer ingreso. Después, el archivo ya no es la contraseña vigente:
borralo o rotalo (docker/README.md, sección Contraseña inicial). Operación diaria: docker/omega.sh ayuda
EOF
aviso "Después del primer ingreso y de cambiar la contraseña, rotá o borrá docker/secretos/admin-password: ya no debe quedar una contraseña en disco."
if [ "$ESCUCHA" != 127.0.0.1 ] && [ "$ESCUCHA" != ::1 ]; then
  aviso "OMEGA escucha en $ESCUCHA sin HTTPS: la sesión viaja en claro por la red. Ver docker/README.md, sección Acceso desde la red."
fi
