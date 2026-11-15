#!/bin/sh
# Suma al sistema los certificados de CA que haya en certs/ (proxy corporativo con inspección TLS).
# Sin archivos .crt no hace nada. Deja además todos juntos en /etc/ssl/certs/secops-ca-extra.pem.
set -eu
ORIGEN=/tmp/certs
DESTINO=/usr/local/share/ca-certificates/secops
cantidad=0
for c in "$ORIGEN"/*.crt; do
  [ -f "$c" ] || continue
  mkdir -p "$DESTINO"
  cp "$c" "$DESTINO/"
  cantidad=$((cantidad + 1))
done
[ "$cantidad" -gt 0 ] || exit 0
mkdir -p /etc/ssl/certs
cat "$DESTINO"/*.crt > /etc/ssl/certs/secops-ca-extra.pem
if command -v update-ca-certificates >/dev/null 2>&1; then
  update-ca-certificates >/dev/null 2>&1
fi
echo "CA corporativa agregada: $cantidad certificado(s)"
