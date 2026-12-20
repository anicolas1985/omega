#!/usr/bin/env bash
# Instala OPA (binario estático fijado por SHA-256) y lo agrega al PATH del job. Lo usan las acciones de OMEGA.
set -Eeuo pipefail
OPA_VERSION="1.4.2"
OPA_SHA256="2c0ccdbbe0b8e2a5d12d9c42d92f1f34f494ffb32d1f3c4ddc36101be637d66f"
destino="${RUNNER_TEMP:-/tmp}/opa-bin"
mkdir -p "$destino"
curl -fsSL -o "$destino/opa" "https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/opa_linux_amd64_static"
echo "${OPA_SHA256}  $destino/opa" | sha256sum -c -
chmod 0755 "$destino/opa"
if [[ -n "${GITHUB_PATH:-}" ]]; then echo "$destino" >> "$GITHUB_PATH"; fi
