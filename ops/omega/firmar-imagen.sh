#!/usr/bin/env bash
# Firma keyless con cosign (OIDC del workflow) una imagen propia recién publicada y verifica la firma.
# Uso: firmar-imagen.sh REGISTRO/omega-...@sha256:...  Requiere cosign en el PATH, permiso id-token: write
# y la sesión del registro abierta (la firma se guarda en el mismo repositorio OCI).
set -Eeuo pipefail
ref="${1:?imagen@sha256 requerida}"
[[ "$ref" =~ ^[a-z0-9.:/_-]+@sha256:[0-9a-f]{64}$ ]] || { echo "Solo se firma por digest: $ref" >&2; exit 2; }
politica="$(dirname "${BASH_SOURCE[0]}")/firmas.json"
identidad="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["propias"]["identidad_regex"])' "$politica")"
emisor="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["propias"]["emisor"])' "$politica")"
cosign sign --yes "$ref"
cosign verify --certificate-identity-regexp "$identidad" --certificate-oidc-issuer "$emisor" "$ref" >/dev/null
echo "Firmada y verificada con cosign: \`$ref\`" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
