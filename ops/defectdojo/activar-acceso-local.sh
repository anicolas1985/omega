#!/usr/bin/env bash
# Deja DefectDojo accesible en https://127.0.0.1:8443 de Ganimede, igual que Argo CD (8081) y OMEGA (28082):
# un port-forward de systemd de usuario que se reinicia solo. Solo escucha en loopback; no publica nada en la red.
# Uso: ops/defectdojo/activar-acceso-local.sh   (idempotente)
set -Eeuo pipefail
CTX=k3d-security-lab
[[ "$(hostname -s)" == "ganimede" ]] || { echo "Destino distinto de Ganimede" >&2; exit 2; }
command -v systemctl >/dev/null && systemctl --user show-environment >/dev/null 2>&1 || {
  echo "Sin systemd de usuario: no se puede dejar el acceso persistente. Usá el port-forward manual de ops/defectdojo/README.md." >&2
  exit 2
}
BIN="$(command -v kubectl)"
KCFG="${KUBECONFIG:-$HOME/.kube/config}"
UNIT="$HOME/.config/systemd/user/defectdojo-port-forward.service"
mkdir -p "$(dirname "$UNIT")"
cat > "$UNIT" <<EOF
[Unit]
Description=DefectDojo en Ganimede (solo loopback)
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
Environment="HOME=$HOME"
Environment="KUBECONFIG=$KCFG"
ExecStart=$BIN --context $CTX -n defectdojo port-forward --address 127.0.0.1 svc/defectdojo-django 8443:443
Restart=always
RestartSec=5
[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable defectdojo-port-forward.service >/dev/null
systemctl --user restart defectdojo-port-forward.service
# El certificado es autofirmado; la respuesta de login confirma que la app contesta.
for _ in $(seq 1 30); do
  if curl --noproxy '*' -ksS --max-time 3 -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/login 2>/dev/null | grep -qE '^(200|302)$'; then
    echo "DefectDojo disponible en https://127.0.0.1:8443/ (usuario admin; contraseña en ~/.local/share/defectdojo-auth/admin-password)"
    exit 0
  fi
  sleep 3
done
echo "El túnel está activo pero DefectDojo todavía no responde. Revisá los Pods: kubectl --context $CTX -n defectdojo get pods" >&2
exit 2
