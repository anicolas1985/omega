#!/usr/bin/env bash
# Instala kind y kubectl fijados por SHA-256 y los agrega al PATH (mismo esquema que .github/actions/opa).
# La imagen de nodo de kind se fija por digest en ops/omega/kind-efimero.yaml.
set -Eeuo pipefail
KIND_VERSION="v0.33.0"
KIND_SHA256="aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d"
KUBECTL_VERSION="v1.35.8"
KUBECTL_SHA256="874d5e72dbb819f43cff16bcd1e4f8bac5b7f2361fe1e55049b0a6c676fb0cbf"
destino="${RUNNER_TEMP:-/tmp}/kind-bin"
mkdir -p "$destino"
curl -fsSL -o "$destino/kind" "https://github.com/kubernetes-sigs/kind/releases/download/${KIND_VERSION}/kind-linux-amd64"
echo "${KIND_SHA256}  $destino/kind" | sha256sum -c -
curl -fsSL -o "$destino/kubectl" "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl"
echo "${KUBECTL_SHA256}  $destino/kubectl" | sha256sum -c -
chmod 0755 "$destino/kind" "$destino/kubectl"
if [[ -n "${GITHUB_PATH:-}" ]]; then echo "$destino" >> "$GITHUB_PATH"; fi
"$destino/kind" version
"$destino/kubectl" version --client
