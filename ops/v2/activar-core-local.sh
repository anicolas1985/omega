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
ExecStart=$BIN --context $CTX -n omega-system port-forward --address 127.0.0.1 svc/omega-v2-core 28082:8080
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
  if curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:28082/salud | grep -q omega-v2-core; then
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
HTML="$(curl --noproxy '*' -fsS --max-time 15 http://127.0.0.1:28082/v3)"
[[ "$HTML" == *'id="omega-v3"'* && "$HTML" == *'id="login"'* ]] || {
  echo "ERROR: el puerto 28082 responde, pero no entrega OMEGA v3" >&2
  exit 2
}
# La cantidad de motores sale del Core (lock de imágenes), no de un número fijo en el script.
python3 - <<'PY'
import json, urllib.error, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def get(path):
    return json.load(opener.open("http://127.0.0.1:28082" + path, timeout=10))
version = get("/api/version")
assert len(version["engines"]) >= 2, version["engines"]
try:
    get("/api/dashboard")
    raise SystemExit("ERROR: el tablero responde sin sesión")
except urllib.error.HTTPError as exc:
    assert exc.code == 401, exc.code
print("Motores habilitados:", ", ".join(version["engines"]), "· datos protegidos por sesión")
PY
echo "OMEGA v3 verificada vía HTTP del host: página de ingreso y API protegida por sesión."
echo "OMEGA v3 Core disponible en http://127.0.0.1:28082/v3, no público."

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
# El override sobrevive a los despliegues independientes del Core ARGUS.
argus_override="$HOME/.config/systemd/user/argus-core-port-forward.service.d"
install -d "$argus_override"
cat > "$argus_override/acceso.conf" <<EOF
[Service]
ExecStart=
ExecStart=$BIN --context $CTX -n argus-system port-forward --address 127.0.0.1 svc/argus-core 28083:18082
EOF
cat > "$HOME/.config/systemd/user/omega-web@.service" <<EOF
[Unit]
Description=Acceso local a %i
After=network-online.target
[Service]
ExecStart=$(command -v python3) "$ACCESS_DIR/acceso-ssh.py" %i --local
Restart=always
RestartSec=2
[Install]
WantedBy=default.target
EOF
systemctl --user disable --now omega-versiones.service
systemctl --user daemon-reload
systemctl --user restart argus-core-port-forward.service
# La interfaz v2 se retiró: sus servicios de acceso dejan de existir en el host.
systemctl --user disable --now omega-acceso@omega2.service omega-web@omega2.service 2>/dev/null || true
for app in omega3 argus; do
  systemctl --user enable "omega-acceso@$app.service" "omega-web@$app.service"
  systemctl --user restart "omega-acceso@$app.service" "omega-web@$app.service"
done
for app in omega3 argus; do
  case "$app" in omega3) port=8085; page=/v3;; argus) port=8083; page=/;; esac
  base="http://127.0.0.1:$port"
  curl --noproxy '*' --retry 15 --retry-all-errors --retry-delay 1 --max-time 5 -fsS "$base$page" >/dev/null
  if [[ "$app" == argus ]]; then
    curl -fsS "$base/" | grep 'id="usuario"' >/dev/null
    tok="$(curl -fsS -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"admin"}' "$base/ssh/session" | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')"
    printf 'Authorization: Bearer %s\n' "$tok" | curl -fsS -H @- "$base/api/v1/session" | python3 -c 'import json,sys;assert json.load(sys.stdin)["role"]=="admin"'
  else
    if [[ "$app" == omega3 ]]; then curl -fsS "$base/" | grep 'data-ssh="true"' >/dev/null; fi
    jar="$(mktemp)"
    trap 'rm -f "$jar"' EXIT
    curl -fsS -c "$jar" -H "Origin: $base" -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"admin"}' "$base/api/session" >/dev/null
    curl -fsS -b "$jar" "$base/api/session" | python3 -c 'import json,sys;assert json.load(sys.stdin)["role"]=="admin"'
    curl -fsS -b "$jar" -H 'X-OMEGA-CSRF: 1' -X POST "$base/api/session/logout" >/dev/null
    rm -f "$jar"
  fi
  echo "Ingreso admin por TCP confirmado en $app, puerto $port"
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
