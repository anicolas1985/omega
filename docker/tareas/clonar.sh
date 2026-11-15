#!/usr/bin/env bash
# Clona repos de GitHub en /repos/<dueño>/<repo>. No escanea.
#
# Uso (dentro del contenedor): clonar [--token-stdin] [-H] [-u USUARIO] repo|dueño/repo ...
#   --token-stdin  lee el token de GitHub de la primera línea de la entrada estándar (vacía = sin token)
#   -H             historial completo (para buscar secretos en commits viejos); sin -H, solo el último commit
#   -u USUARIO     dueño por defecto para los items que no lo indican
set -uo pipefail
REPOS="${SECOPS_REPOS:-/repos}"
USUARIO=""
HISTORIA=0
GH_TOKEN=""
NOMBRE_VALIDO='^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$'

items=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --token-stdin) IFS= read -r GH_TOKEN || true; shift ;;
    -H) HISTORIA=1; shift ;;
    -u) USUARIO="${2:-}"; shift 2 ;;
    -*) echo "Opción desconocida: $1" >&2; exit 2 ;;
    *) items+=("$1"); shift ;;
  esac
done
[ "${#items[@]}" -gt 0 ] || { echo "Indicá al menos un repo (repo o dueño/repo)." >&2; exit 2; }

clonar() {   # dueño nombre destino
  local url="https://github.com/$1/$2.git" destino="$3" salida rc
  local profundidad=(--depth 1)
  [ "$HISTORIA" -eq 1 ] && profundidad=()
  rm -rf "$destino"
  mkdir -p "$(dirname "$destino")"
  if [ -n "$GH_TOKEN" ]; then
    # El token viaja en variables de entorno de git: no queda en la línea de comandos ni en .git/config.
    local auth
    auth="$(printf '%s:%s' "${USUARIO:-$1}" "$GH_TOKEN" | base64 -w0)"
    salida="$(GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=2 \
      GIT_CONFIG_KEY_0=credential.helper GIT_CONFIG_VALUE_0='' \
      GIT_CONFIG_KEY_1=http.extraheader GIT_CONFIG_VALUE_1="Authorization: Basic $auth" \
      git clone "${profundidad[@]}" -q "$url" "$destino" 2>&1)"
    rc=$?
    salida="${salida//"$GH_TOKEN"/***}"
  else
    salida="$(GIT_TERMINAL_PROMPT=0 git clone "${profundidad[@]}" -q "$url" "$destino" 2>&1)"
    rc=$?
  fi
  [ -n "$salida" ] && printf '%s\n' "$salida" | sed 's/^/  /'
  [ "$rc" -eq 0 ] && [ -d "$destino/.git" ]
}

ok=(); mal=()
for item in "${items[@]}"; do
  ruta="${item%%|*}"
  if [[ "$ruta" == */* ]]; then dueno="${ruta%%/*}"; nombre="${ruta#*/}"; else dueno="$USUARIO"; nombre="$ruta"; fi
  nombre="${nombre%.git}"
  if [ -z "$dueno" ]; then
    echo "ERROR: '$item' no indica dueño: usá -u USUARIO o escribí dueño/repo"; mal+=("$item"); continue
  fi
  if ! [[ "$dueno" =~ $NOMBRE_VALIDO && "$nombre" =~ $NOMBRE_VALIDO ]] || [ "$nombre" = ".." ] || [ "$dueno" = ".." ]; then
    echo "ERROR: nombre inválido '$item' (letras, números, punto, guion y guion bajo)"; mal+=("$item"); continue
  fi
  echo "=== $dueno/$nombre"
  if clonar "$dueno" "$nombre" "$REPOS/$dueno/$nombre"; then
    ok+=("$dueno/$nombre")
  else
    echo "  ERROR al clonar"
    rm -rf "${REPOS:?}/$dueno/$nombre"
    rmdir "$REPOS/$dueno" 2>/dev/null || true
    if [ -z "$GH_TOKEN" ]; then
      echo "  (sin token solo se bajan repos públicos: si es privado, volvé a correr e ingresá el token)"
    else
      echo "  (revisá el nombre y que el token tenga acceso a este repo con Contents: Read-only)"
    fi
    mal+=("$dueno/$nombre")
  fi
done

echo
echo "Descargados (${#ok[@]}): ${ok[*]:-ninguno}"
if [ "${#mal[@]}" -gt 0 ]; then
  echo "Con error (${#mal[@]}): ${mal[*]}"
  exit 1
fi
