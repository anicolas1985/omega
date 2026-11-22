#!/usr/bin/env bash
# Acceso local persistente OMEGA v2, sin exponer servicios a la red.
set -Eeuo pipefail
CTX=k3d-security-lab
NS=omega-poc
UNIT=omega-v2-port-forward.service
PORT=18081
fail() { echo "::error::$*" >&2; exit 1; }
[[ "$(hostname -s)" == "ganimede" ]] || fail "Este instalador solo se ejecuta en Ganimede"
command -v kubectl >/dev/null || fail "No se encontro kubectl"
command -v systemctl >/dev/null || fail "No se encontro systemctl"
command -v loginctl >/dev/null || fail "No se encontro loginctl"
command -v curl >/dev/null || fail "No se encontro curl"
kubectl --context "$CTX" -n "$NS" rollout status deployment/omega-ux-preview --timeout=120s
kubectl --context "$CTX" -n "$NS" get svc omega-ux-preview >/dev/null ||
  fail "No existe Service omega-ux-preview"

# Runner como servicio, sin depender de la sesion SSH.
UID_ACTUAL="$(id -u)"
export XDG_RUNTIME_DIR="/run/user/$UID_ACTUAL"
export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
[[ -S "$XDG_RUNTIME_DIR/bus" ]] ||
  fail "No existe bus de systemd --user en $XDG_RUNTIME_DIR"
systemctl --user show-environment >/dev/null ||
  fail "No se pudo conectar al systemd --user del runner"

# Linger garantiza continuidad tras logout y boot.
USUARIO="$(id -un)"
LINGER="$(loginctl show-user "$USUARIO" --property=Linger --value)"
if [[ "$LINGER" != "yes" ]]; then
  echo "El usuario $USUARIO no tiene linger habilitado"
  if timeout 10 loginctl enable-linger "$USUARIO" >/dev/null 2>&1; then
    echo "Linger habilitado directamente por loginctl"
  elif command -v sudo >/dev/null && sudo -n loginctl enable-linger "$USUARIO" >/dev/null 2>&1; then
    echo "Linger habilitado con sudo no interactivo"
  else
    echo "::warning::Sin linger: el servicio funcionara ahora, pero para reiniciarlo antes de iniciar sesion debe ejecutarse una vez: sudo loginctl enable-linger $USUARIO"
  fi
fi
LINGER="$(loginctl show-user "$USUARIO" --property=Linger --value)"

# Migrar un port-forward manual preexistente sin interferir con otros procesos.
# Solo se puede reemplazar un kubectl propio, hacia omega-ux-preview:8080.
if ! systemctl --user is-active --quiet "$UNIT"; then
  OCUPADO="$(ss -lntpH "( sport = :$PORT )" || true)"
  if [[ -n "$OCUPADO" ]]; then
    echo "Puerto ocupado: $OCUPADO"
    PID="$(printf '%s' "$OCUPADO" | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2 || true)"
    [[ "$PID" =~ ^[0-9]+$ ]] || fail "No se puede identificar al proceso de $PORT"
    DUEÑO="$(stat -c %u "/proc/$PID" 2>/dev/null || true)"
    [[ "$DUEÑO" == "$(id -u)" ]] || fail "Puerto $PORT ocupado por un proceso de otro usuario"
    ARGS="$(tr '\\0' ' ' < "/proc/$PID/cmdline" 2>/dev/null || true)"
    if [[ "$ARGS" == *kubectl* && "$ARGS" == *port-forward* &&
          "$ARGS" == *omega-ux-preview* && "$ARGS" == *"$PORT:8080"* ]]; then
      echo "Migrando port-forward manual de OMEGA v2 (PID=$PID) a systemd"
      kill -TERM "$PID"
      for _ in $(seq 1 15); do
        ss -lntH "( sport = :$PORT )" | grep -q . || break
        sleep 1
      done
      ss -lntH "( sport = :$PORT )" | grep -q . &&
        fail "El puerto $PORT siguio ocupado tras detener el antiguo kubectl"
    else
      fail "El puerto $PORT no pertenece a un port-forward manual reconocido de OMEGA v2"
    fi
  fi
fi

KUBECTL_BIN="$(command -v kubectl)"
KUBECONFIG_HOST="$(printenv KUBECONFIG || true)"
[[ -n "$KUBECONFIG_HOST" ]] || KUBECONFIG_HOST="$HOME/.kube/config"
[[ -f "$KUBECONFIG_HOST" ]] || fail "No existe kubeconfig en $KUBECONFIG_HOST"
UNITS_DIR="$HOME/.config/systemd/user"
mkdir -p "$UNITS_DIR"
cat > "$UNITS_DIR/$UNIT" <<EOF
[Unit]
Description=OMEGA v2 UX: acceso local a Kubernetes por port-forward
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment="HOME=$HOME"
Environment="KUBECONFIG=$KUBECONFIG_HOST"
ExecStart=$KUBECTL_BIN --context $CTX -n $NS port-forward --address 127.0.0.1 svc/omega-ux-preview $PORT:8080
Restart=always
RestartSec=5
StartLimitIntervalSec=0
TimeoutStopSec=10

[Install]
WantedBy=default.target
EOF

echo "== Instalar acceso persistente =="
systemctl --user daemon-reload
systemctl --user enable "$UNIT"
systemctl --user restart "$UNIT"

echo "== Probar endpoint local de UX v2 =="
ok=no
for _ in $(seq 1 20); do
  if curl --noproxy '*' --silent --show-error --fail --max-time 3 \
      -o /dev/null "http://127.0.0.1:$PORT/v2" 2>/dev/null; then
    ok=yes
    break
  fi
  sleep 2
done
if [[ "$ok" != "yes" ]]; then
  systemctl --user status "$UNIT" --no-pager || true
  journalctl --user -u "$UNIT" -n 25 --no-pager || true
  fail "La interfaz OMEGA v2 no respondio localmente por el puerto $PORT"
fi
systemctl --user is-active --quiet "$UNIT" || fail "La unidad no esta activa"
systemctl --user is-enabled --quiet "$UNIT" || fail "La unidad no esta habilitada"
echo "OMEGA v2 responde HTTP 200 en http://127.0.0.1:$PORT/v2"
echo "Unidad $UNIT activa, habilitada y con reinicio automatico"
if [[ "$LINGER" != "yes" ]]; then
  echo "::warning::Persistencia despues de logout/reboot pendiente: sudo loginctl enable-linger $USUARIO"
fi
if [[ -n "$(printenv GITHUB_STEP_SUMMARY || true)" ]]; then
  {
    echo "### Acceso persistente OMEGA v2"
    echo "- systemd --user: $UNIT activo y habilitado; linger=$LINGER."
    if [[ "$LINGER" != "yes" ]]; then echo "- Para persistencia sin login: sudo loginctl enable-linger $USUARIO"; fi
    echo "- HTTP 200: http://127.0.0.1:$PORT/v2 en Ganimede."
    echo "- Bind exclusivo loopback; no se expone a la red."
  } >> "$GITHUB_STEP_SUMMARY"
fi
