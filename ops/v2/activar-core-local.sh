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

# El túnel abre estos sockets con los permisos del usuario SSH (sin listener TCP adicional).
ACCESS_DIR="$HOME/.local/share/omega-acceso"
install -d -m 0700 "$ACCESS_DIR"
if [[ ! -s "$ACCESS_DIR/omega-password" ]]; then
  (umask 077; python3 -c 'import secrets; print(secrets.token_urlsafe(40))' > "$ACCESS_DIR/omega-password.tmp")
  mv "$ACCESS_DIR/omega-password.tmp" "$ACCESS_DIR/omega-password"
fi
kubectl --context "$CTX" -n omega-system exec -i deploy/omega-v2-core -- python3 -m omega_v2.auth asegurar ssh.local admin < "$ACCESS_DIR/omega-password"
install -m 0600 "$(dirname "$0")/acceso-ssh.py" "$ACCESS_DIR/acceso-ssh.py"
cat > "$HOME/.config/systemd/user/omega-acceso@.service" <<EOF
[Unit]
Description=Acceso SSH privado a %i
[Service]
ExecStart=$(command -v python3) "$ACCESS_DIR/acceso-ssh.py" %i
UMask=0077
Restart=on-failure
[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
for app in omega2 omega3 argus; do
  systemctl --user enable "omega-acceso@$app.service"
  systemctl --user restart "omega-acceso@$app.service"
done
for app in omega2 omega3 argus; do
  case "$app" in omega2) port=18082;; omega3) port=8085;; argus) port=18083;; esac
  sock="$ACCESS_DIR/$app.sock"
  for _ in $(seq 1 15); do [[ -S "$sock" ]] && break; sleep 1; done
  [[ "$(stat -c %a "$sock")" == 700 ]]
  base="http://127.0.0.1:$port"
  if [[ "$app" == omega3 ]]; then
    curl -fsS --unix-socket "$sock" "$base/v3" | grep 'data-ssh="true"' >/dev/null
  fi
  if [[ "$app" == argus ]]; then
    curl -fsS --unix-socket "$sock" "$base/" | grep 'id="usuario"' >/dev/null
    tok="$(curl -fsS --unix-socket "$sock" -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"admin"}' "$base/ssh/session" | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')"
    printf 'Authorization: Bearer %s\n' "$tok" | curl -fsS --unix-socket "$sock" -H @- "$base/api/v1/session" | python3 -c 'import json,sys; assert json.load(sys.stdin)["role"]=="admin"'
  else
    jar="$(mktemp)"
    curl -fsS --unix-socket "$sock" -c "$jar" -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"admin"}' "$base/api/session" | python3 -c 'import json,sys; assert json.load(sys.stdin)["role"]=="admin"'
    curl -fsS --unix-socket "$sock" -b "$jar" -H 'X-OMEGA-CSRF: 1' -X POST "$base/api/session/logout" >/dev/null
    rm -f "$jar"
  fi
  echo "Ingreso de administrador por socket privado verificado en $app"
done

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
