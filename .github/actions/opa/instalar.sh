#!/usr/bin/env bash
# Instala OPA (gate de políticas, §6) y age (bóveda de secretos, §3), fijados por SHA-256, y los agrega al PATH.
set -Eeuo pipefail
OPA_VERSION="1.4.2"
OPA_SHA256="2c0ccdbbe0b8e2a5d12d9c42d92f1f34f494ffb32d1f3c4ddc36101be637d66f"
AGE_VERSION="1.2.1"
AGE_SHA256="7df45a6cc87d4da11cc03a539a7470c15b1041ab2b396af088fe9990f7c79d50"
destino="${RUNNER_TEMP:-/tmp}/opa-bin"
mkdir -p "$destino"
curl -fsSL -o "$destino/opa" "https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/opa_linux_amd64_static"
echo "${OPA_SHA256}  $destino/opa" | sha256sum -c -
chmod 0755 "$destino/opa"
curl -fsSL -o "$destino/age.tgz" "https://github.com/FiloSottile/age/releases/download/v${AGE_VERSION}/age-v${AGE_VERSION}-linux-amd64.tar.gz"
echo "${AGE_SHA256}  $destino/age.tgz" | sha256sum -c -
tar -xzf "$destino/age.tgz" -C "$destino" --strip-components=1 age/age age/age-keygen
rm -f "$destino/age.tgz"
if [[ -n "${GITHUB_PATH:-}" ]]; then echo "$destino" >> "$GITHUB_PATH"; fi
