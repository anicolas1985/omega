#!/usr/bin/env bash
# actualizar_bases.sh - baja o actualiza las bases de vulnerabilidades de Trivy y Grype.
#
# Uso:   ./actualizar_bases.sh
# Se puede repetir cuando quieras: solo baja lo que cambió. Conviene correrlo una vez por día.
# Las bases quedan en $OMEGA_DATOS/bases (por defecto ~/omega-datos/bases).
set -euo pipefail
AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/comun.sh
. "$AQUI/lib/comun.sh"

exigir_no_root
exigir_docker
exigir_imagen
preparar_datos
flags_comunes
docker run "${FLAGS[@]}" -v "$DATOS/bases:/bases" "$IMAGEN" bases
