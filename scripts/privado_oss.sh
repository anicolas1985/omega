#!/usr/bin/env bash
# Ejecutar SOLO desde el host con Docker y Privado CLI. NUNCA dentro de Omega.
# No se le da socket Docker al servicio web/programador de Omega.
set -euo pipefail
umask 077

if [[ "$(printenv OMEGA_PRIVADO_HABILITADO || true)" != "1" ||
      "$(printenv OMEGA_PRIVADO_EGRESO_VALIDADO || true)" != "1" ]]; then
  echo "Privado OSS no habilitado: faltan la aprobación operativa y la verificación de egreso." >&2
  echo "Requiere OMEGA_PRIVADO_HABILITADO=1 y OMEGA_PRIVADO_EGRESO_VALIDADO=1." >&2
  exit 2
fi
if [[ "$#" -ne 1 || ! "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$ ]]; then
  echo "Uso: ./privado_oss.sh nombre-repositorio" >&2
  exit 2
fi
for herramienta in docker privado python3 flock timeout; do
  command -v "$herramienta" >/dev/null || { echo "Falta herramienta de host: $herramienta" >&2; exit 2; }
done

repo="$1"
raiz="$HOME/omega-servicio"
origen="$raiz/repos/$repo"
if [[ ! -d "$origen" || -L "$origen" ]]; then
  echo "Repositorio no encontrado o enlace no permitido." >&2
  exit 2
fi

mkdir -p "$raiz"
exec 9>"$raiz/.privado-oss.lock"
flock -n 9 || { echo "Ya hay un análisis Privado OSS en curso." >&2; exit 2; }

# No imprimir metadatos del código ni resultados brutos.
ultimo="$(docker compose --project-directory "$raiz" exec -T omega omega privado ultimo "$repo")"
escaneo="$(printf '%s' "$ultimo" | python3 -c 'import json,sys; print(json.load(sys.stdin)["escaneo"])')"
if [[ ! "$escaneo" =~ ^[0-9]{8}-[0-9]{6}_[a-z0-9]{1,12}$ ]]; then
  echo "ID del último escaneo inválido." >&2
  exit 2
fi

temporal="$(mktemp -d)"
trap 'rm -rf -- "$temporal"' EXIT
mkdir -p "$temporal/repo" "$temporal/privado-home"
# Copia aislada: no permitir que el motor escriba en el repositorio persistente.
cp -a -- "$origen/." "$temporal/repo/"
find "$temporal/repo" -type l -delete

# Desactivar telemetría del CLI. No sustituye la validación de red del motor.
if ! HOME="$temporal/privado-home" privado config metrics --disable \
     >"$temporal/config.log" 2>&1; then
  echo "No fue posible desactivar la telemetría de Privado CLI." >&2
  exit 2
fi

# Privado CLI usa Docker en el host e inicia una imagen del fabricante.
# --skip-upload evita el upload de resultados; NO garantiza ausencia de egreso.
# --skip-dependency-download puede reducir cobertura, por eso se marca como parcial.
if ! HOME="$temporal/privado-home" \
  timeout --signal=TERM --kill-after=30s 1800s \
  privado scan "$temporal/repo" --skip-upload --skip-dependency-download --overwrite \
  >"$temporal/scan.log" 2>&1; then
  echo "Privado OSS no terminó correctamente. No se importaron hallazgos." >&2
  exit 2
fi
raw="$temporal/repo/.privado/privado.json"
if [[ ! -s "$raw" || -L "$raw" ]]; then
  echo "Privado OSS no generó un JSON de resultados válido." >&2
  exit 2
fi
if (( $(stat -c '%s' "$raw") > 52428800 )); then
  echo "El JSON de Privado supera 50 MB: no se importó." >&2
  exit 2
fi

# Ingesta vía stdin: el JSON bruto nunca se copia a informes/ ni a la web.
docker compose --project-directory "$raiz" exec -T omega \
  omega privado importar "$repo" "$escaneo" < "$raw"

echo "Privado OSS: resultado saneado e integrado al último escaneo de $repo."
