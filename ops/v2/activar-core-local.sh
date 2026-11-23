#!/usr/bin/env bash
# Se ejecuta únicamente después del smoke test de Core y Worker.
set -Eeuo pipefail
CTX=k3d-security-lab
[[ "$(hostname -s)" == "ganimede" ]] || exit 2
kubectl --context "$CTX" -n omega-system rollout status deployment/omega-v2-core --timeout=120s
UNIT="$HOME/.config/systemd/user/omega-v2-port-forward.service"
BACKUP="$UNIT.old"
mkdir -p "$(dirname "$UNIT")"
if [[ -f "$UNIT" ]]; then cp -p "$UNIT" "$BACKUP"; fi
BIN="$(command -v kubectl)"
KCFG="${KUBECONFIG:-$HOME/.kube/config}"
cat > "$UNIT" <<EOF
[Unit]
Description=OMEGA v2 Core UI, acceso local loopback
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
Environment="HOME=$HOME"
Environment="KUBECONFIG=$KCFG"
ExecStart=$BIN --context $CTX -n omega-system port-forward --address 127.0.0.1 svc/omega-v2-core 8082:8080
Restart=always
RestartSec=5
[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable omega-v2-port-forward.service
systemctl --user restart omega-v2-port-forward.service
ok=no
for _ in $(seq 1 30); do
  if curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:8082/salud | grep -q omega-v2-core; then
    ok=yes;break
  fi
  sleep 2
done
if [[ "$ok" != yes ]]; then
  if [[ -f "$BACKUP" ]]; then
    cp -p "$BACKUP" "$UNIT"
    systemctl --user daemon-reload
    systemctl --user restart omega-v2-port-forward.service || true
  fi
  echo "Fallo acceso local a OMEGA v2: se restauró el unit anterior" >&2
  exit 2
fi
# Verificar que el puerto del host entregue la UX integrada, no solamente una respuesta /salud.
HTML="$(curl --noproxy '*' -fsS --max-time 15 http://127.0.0.1:8082/v2)"
[[ "$HTML" == *"Panel de Seguridad"* && "$HTML" == *"SECURITY WORKSPACE"* && "$HTML" == *"login-form"* ]] || {
  echo "ERROR: el puerto 8082 responde, pero no entrega la UX integrada" >&2
  exit 2
}
# La cantidad de motores sale del Core (lock de imágenes), no de un número fijo en el script.
python3 - <<'PY'
import json, urllib.error, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def get(path):
    return json.load(opener.open("http://127.0.0.1:8082" + path, timeout=10))
version = get("/api/version")
assert len(version["engines"]) >= 2, version["engines"]
try:
    get("/api/dashboard")
    raise SystemExit("ERROR: el tablero responde sin sesión")
except urllib.error.HTTPError as exc:
    assert exc.code == 401, exc.code
print("Motores habilitados:", ", ".join(version["engines"]), "· datos protegidos por sesión")
PY
echo "UX integrada verificada vía HTTP del host: Panel de Seguridad, Security Workspace y API de métricas."
echo "OMEGA v2 Core disponible en http://127.0.0.1:8082/v2, no público."

# El puerto 8085 abre la interfaz v3 en el mismo Core autenticado.
sed 's/8082:8080/8085:8080/;s/OMEGA v2 Core UI/OMEGA v3 UI/' "$UNIT" > "$HOME/.config/systemd/user/omega-versiones.service"
systemctl --user daemon-reload
systemctl --user enable omega-versiones.service
systemctl --user restart omega-versiones.service
curl --noproxy '*' -fLsS --retry 12 --retry-connrefused --retry-delay 1 --max-time 5 http://127.0.0.1:8085/ | grep 'id="omega-v3"'
echo "OMEGA v3 verificada en 8085"

# Acceso local de Argo CD con el mismo contexto de Kubernetes.
ARGO_UNIT="$HOME/.config/systemd/user/argocd-port-forward.service"
cat > "$ARGO_UNIT" <<EOF
[Unit]
Description=Argo CD UI en Ganimede
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
Environment="KUBECONFIG=$KCFG"
ExecStart=$BIN --context $CTX -n argocd port-forward --address 127.0.0.1 svc/argocd-server 8081:443
Restart=always
RestartSec=5
[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable argocd-port-forward.service
systemctl --user restart argocd-port-forward.service
# Argo CD usa certificado de laboratorio autofirmado sobre loopback.
for _ in $(seq 1 20); do
  if curl --noproxy '*' -kfsS --max-time 3 https://127.0.0.1:8081/api/version |
     python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("Version") else 1)'; then
    echo "Argo CD disponible en https://127.0.0.1:8081/"
    exit 0
  fi
  sleep 2
done
echo "No se pudo validar Argo CD en el puerto 8081" >&2
exit 2
