#!/usr/bin/env bash
# escanear.sh - escanea repos ya descargados con clonar.sh. Cada repo corre en su propio contenedor.
#
# Uso:   ./escanear.sh -l                      lista los repos descargados
#        ./escanear.sh -t                      escanea TODOS los descargados
#        ./escanear.sh item [item ...]         escanea los indicados
#   item:  dueño/repo  |  "dueño/repo|carpeta"  |  repo (si hay uno solo con ese nombre)
#   -b   deja que cada herramienta actualice sus bases durante el escaneo (sin -b, las bases se
#        actualizan solas antes de escanear si faltan o tienen más de 24 horas)
#   -k   no consulta KEV ni EPSS por internet (prioriza solo por severidad)
#   -v   muestra en vivo la salida de cada herramienta (sin -v, el avance aparece cada 15 s)
# Los informes quedan en $OMEGA_DATOS/informes (por defecto ~/omega-datos/informes).
set -uo pipefail
AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/comun.sh
. "$AQUI/lib/comun.sh"

ayuda() { sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

LISTAR=0; TODOS=0; BASES=0; EXTRA=(); SINKEV=()
while getopts "ltvkbh" o; do
  case "$o" in
    l) LISTAR=1 ;;
    t) TODOS=1 ;;
    v) EXTRA+=(-v) ;;
    k) EXTRA+=(--sin-kev); SINKEV=(--sin-kev) ;;
    b) EXTRA+=(--actualizar-bases); BASES=1 ;;
    h) ayuda; exit 0 ;;
    *) ayuda; exit 2 ;;
  esac
done
shift $((OPTIND - 1))

exigir_no_root
preparar_datos
REPOS="$DATOS/repos"

descargados() {   # imprime dueño/repo de cada repo descargado
  local d
  for d in "$REPOS"/*/*/; do
    if [ -d "${d}.git" ]; then d="${d%/}"; echo "${d#"$REPOS"/}"; fi
  done
}

if [ "$LISTAR" -eq 1 ]; then
  echo "Repos descargados en $REPOS:"
  descargados | sed 's/^/  - /'
  exit 0
fi

items=("$@")
if [ "$TODOS" -eq 1 ]; then
  while IFS= read -r r; do [ -n "$r" ] && items+=("$r"); done < <(descargados)
fi
[ "${#items[@]}" -gt 0 ] || { ayuda; exit 2; }

exigir_docker
exigir_imagen
bases_vencidas() {   # verdadero si las bases faltan, quedaron incompletas o tienen más de 24 horas
  local registro="$DATOS/bases/bases.json"
  [ ! -f "$DATOS/bases/trivy/db/trivy.db" ] || [ ! -f "$registro" ] \
    || ! grep -q '"completo": true' "$registro" || [ -n "$(find "$registro" -mmin +1440)" ]
}
if [ "$BASES" -eq 0 ] && bases_vencidas; then
  echo "=== Las bases faltan o tienen más de 24 horas: se actualizan antes de escanear"
  "$AQUI/actualizar_bases.sh" || error "no se pudieron actualizar las bases (ver la salida de arriba)"
fi

resolver() {   # item sin carpeta -> imprime dueño/repo, AMBIGUO:..., o nada
  local ruta="$1" c hallados=()
  if [[ "$ruta" == */* ]]; then
    if [ -d "$REPOS/$ruta/.git" ]; then echo "$ruta"; fi
    return
  fi
  for c in "$REPOS"/*/"$ruta"; do
    if [ -d "$c/.git" ]; then hallados+=("${c#"$REPOS"/}"); fi
  done
  if [ "${#hallados[@]}" -eq 1 ]; then echo "${hallados[0]}"
  elif [ "${#hallados[@]}" -gt 1 ]; then echo "AMBIGUO:${hallados[*]}"; fi
}

flags_comunes
VOLUMENES=(-v "$REPOS:/repos:ro" -v "$DATOS/bases:/bases" -v "$DATOS/trabajo:/trabajo" -v "$DATOS/informes:/informes")
ok=0; mal=0
for item in "${items[@]}"; do
  ruta="${item%%|*}"; sub=""
  [[ "$item" == *"|"* ]] && sub="${item#*|}"
  rel="$(resolver "$ruta")"
  if [ -z "$rel" ]; then echo "No está descargado: '$item'  (ver lista: ./escanear.sh -l)"; mal=$((mal + 1)); continue; fi
  if [[ "$rel" == AMBIGUO:* ]]; then echo "'$item' es ambiguo (${rel#AMBIGUO:}): indicá dueño/repo"; mal=$((mal + 1)); continue; fi
  if [[ "$sub" == *..* ]] || [ ! -d "$REPOS/$rel${sub:+/$sub}" ]; then
    echo "No existe la carpeta '$sub' dentro de $rel"; mal=$((mal + 1)); continue
  fi
  nombre="${rel#*/}${sub:+-${sub//\//-}}"
  echo; echo "=== $rel${sub:+ ($sub)}"
  docker run "${FLAGS[@]}" "${VOLUMENES[@]}" "$IMAGEN" \
    escanear "/repos/$rel${sub:+/$sub}" --out-base /informes --repo-name "$nombre" "${EXTRA[@]}" \
    | sed -u "s#/informes/#$DATOS/informes/#g"
  if [ "${PIPESTATUS[0]}" -eq 0 ]; then ok=$((ok + 1)); else mal=$((mal + 1)); fi
done

if [ "$ok" -gt 0 ]; then
  echo; echo "=== Informe único de todos los repos"
  docker run "${FLAGS[@]}" "${VOLUMENES[@]}" "$IMAGEN" consolidado "${SINKEV[@]}" \
    | sed -u "s#/informes/#$DATOS/informes/#g"
fi
echo
echo "Escaneados: $ok   Con problema: $mal"
echo "Informes en: $DATOS/informes  (una carpeta por repo; dentro, una por fecha_commit, con su .zip)"
echo "Informe único (abrir con el navegador): $DATOS/informes/informe_global.html"
[ "$mal" -eq 0 ]
