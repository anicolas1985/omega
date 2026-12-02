#!/usr/bin/env bash
# Se ejecuta únicamente después del smoke test de Core y Worker.
set -Eeuo pipefail
CTX=k3d-security-lab
etapa="rollout del Core"
trap 'printf "ERROR: activación de OMEGA, etapa %s (línea %s, código %s)\n" "$etapa" "$LINENO" "$?" >&2' ERR
[[ "$(hostname -s)" == "ganimede" ]] || exit 2
kubectl --context "$CTX" -n omega-system rollout status deployment/omega-v2-core --timeout=120s

etapa="bus systemd del usuario del runner"
# El runner puede ejecutarse como servicio sin una sesión de inicio de usuario.
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"
if ! systemctl --user show-environment >/dev/null; then
  echo "No se pudo conectar al systemd de usuario. Revisar que el gestor del usuario del runner esté activo en Ganimede." >&2
  exit 2
fi

etapa="acceso directo al Core"
UNIT="$HOME/.config/systemd/user/omega-v2-port-forward.service"
BACKUP="$UNIT.old"
mkdir -p "$(dirname "$UNIT")"
if [[ -f "$UNIT" ]]; then cp -p "$UNIT" "$BACKUP"; fi
BIN="$(command -v kubectl)"
KCFG="${KUBECONFIG:-$HOME/.kube/config}"
cat > "$UNIT" <<EOF
[Unit]
Description=OMEGA Core, acceso local loopback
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
  echo "ERROR: el puerto 28082 responde, pero no entrega OMEGA" >&2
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
    get("/api/v3/overview")
    raise SystemExit("ERROR: el tablero responde sin sesión")
except urllib.error.HTTPError as exc:
    assert exc.code == 401, exc.code
print("Motores habilitados:", ", ".join(version["engines"]), "· datos protegidos por sesión")
PY
echo "OMEGA verificada vía HTTP del host: página de ingreso y API protegida por sesión."
echo "OMEGA Core disponible en http://127.0.0.1:28082/v3, no público."

etapa="credencial del acceso privado"
# El túnel abre estos sockets con los permisos del usuario SSH (sin listener TCP adicional).
ACCESS_DIR="$HOME/.local/share/omega-acceso"
install -d -m 0700 "$ACCESS_DIR"
if [[ ! -s "$ACCESS_DIR/omega-password" ]]; then
  (umask 077; python3 -c 'import secrets; print(secrets.token_urlsafe(40))' > "$ACCESS_DIR/omega-password.tmp")
  mv "$ACCESS_DIR/omega-password.tmp" "$ACCESS_DIR/omega-password"
fi
kubectl --context "$CTX" -n omega-system exec -i deploy/omega-v2-core -- python3 -m omega.auth asegurar ssh.local admin < "$ACCESS_DIR/omega-password"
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
etapa="servicios privados de OMEGA"
systemctl --user daemon-reload
# Una instalación actual puede haber retirado ya estos units.
for unit in omega-versiones.service omega-acceso@omega2.service omega-web@omega2.service; do
  if [[ "$(systemctl --user show --property=LoadState --value "$unit")" == loaded ]]; then
    systemctl --user disable --now "$unit"
  fi
done
systemctl --user enable omega-acceso@omega3.service omega-web@omega3.service
systemctl --user restart omega-acceso@omega3.service omega-web@omega3.service

etapa="verificación del ingreso privado de OMEGA"
verificar_omega() (
  local base="http://127.0.0.1:8085" jar html
  html="$(curl --noproxy '*' --retry 15 --retry-all-errors --retry-delay 1 --max-time 5 -fsS "$base/")"
  if [[ "$html" != *'data-ssh="true"'* ]]; then
    echo "ERROR: el acceso local no entrega la página de ingreso de OMEGA" >&2
    return 2
  fi
  jar="$(mktemp)"
  trap 'rm -f -- "$jar"' EXIT
  curl --noproxy '*' --max-time 15 -fsS -c "$jar" -H "Origin: $base" -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"admin"}' "$base/api/session" >/dev/null
  curl --noproxy '*' --max-time 15 -fsS -b "$jar" "$base/api/session" | python3 -c 'import json,sys;assert json.load(sys.stdin)["role"]=="admin"'
  curl --noproxy '*' --max-time 15 -fsS -b "$jar" -H 'X-OMEGA-CSRF: 1' -X POST "$base/api/session/logout" >/dev/null
  echo "Ingreso admin por TCP confirmado en OMEGA, puerto 8085"
)
verificar_omega

# ARGUS conserva su configuración de acceso y se verifica por separado.
configurar_argus() {
  # El override sobrevive a los despliegues independientes del Core ARGUS.
  local argus_override="$HOME/.config/systemd/user/argus-core-port-forward.service.d"
  install -d "$argus_override" || return
  cat > "$argus_override/acceso.conf" <<EOF || return
[Service]
ExecStart=
ExecStart=$BIN --context $CTX -n argus-system port-forward --address 127.0.0.1 svc/argus-core 28083:18082
EOF
  systemctl --user daemon-reload || return
  systemctl --user restart argus-core-port-forward.service || return
  systemctl --user enable omega-acceso@argus.service omega-web@argus.service || return
  systemctl --user restart omega-acceso@argus.service omega-web@argus.service
}

verificar_argus() {
  local base="http://127.0.0.1:8083"
  curl --noproxy '*' --retry 15 --retry-all-errors --retry-delay 1 --max-time 5 -fsS "$base/" >/dev/null || return
  curl -fsS "$base/" | grep 'id="usuario"' >/dev/null || return
  local tok
  tok="$(curl -fsS -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' -d '{"username":"admin","password":"admin"}' "$base/ssh/session" | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')"
  printf 'Authorization: Bearer %s\n' "$tok" | curl -fsS -H @- "$base/api/v1/session" | python3 -c 'import json,sys;assert json.load(sys.stdin)["role"]=="admin"'
}
if configurar_argus && verificar_argus; then
  echo "Ingreso admin de ARGUS confirmado en puerto 8083"
else
  echo "AVISO: falló la configuración o verificación del acceso local de ARGUS (8083)." >&2
fi

etapa="acceso local de Argo CD"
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
