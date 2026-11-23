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

# Portal de versiones en un puerto propio, sin acceso a datos ni credenciales.
PORTAL="$HOME/.local/share/omega-versiones"
install -d -m 0700 "$PORTAL"
cat > "$PORTAL/index.html" <<'HTML'
<!doctype html>
<html lang="es-AR"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>OMEGA · Versiones y novedades</title>
<style>
:root{color-scheme:dark;font:17px/1.55 system-ui;background:#101b29;color:#ecf3fa}
body{max-width:54rem;margin:auto;padding:clamp(1.2rem,5vw,4rem)}
header{border-bottom:1px solid #476078;padding-bottom:1rem}h1,h2,p{margin:0 0 .65rem}
h1{font-size:clamp(2rem,5vw,3.2rem)}section{padding:1.5rem 0;border-bottom:1px solid #364b62}
a{color:#8ed9ff}a:focus-visible{outline:3px solid white;outline-offset:4px}
.new{border-left:4px solid #66dbad;background:#1a3040;padding:1.35rem;margin-top:1.4rem}
small{color:#adc1d3}
</style><main><header><small>OMEGA · Ganimede · 8085</small><h1>Versiones y novedades</h1></header>
<section class="new"><small>ÚLTIMA ENTREGA EN V2</small><h2>Monitor de ejecución e informe técnico</h2>
<p>En una evaluación en curso, elegí <b>Seguir en vivo</b> para ver el avance por motor, la duración y la última señal. En una finalizada, elegí <b>Ver resultado</b> para abrir o descargar el informe técnico en HTML o PDF.</p>
<a href="http://127.0.0.1:8082/v2#evaluaciones">Probar en Evaluaciones →</a></section>
<section><small>VERSIÓN ACTIVA · 8082</small><h2>OMEGA v2</h2><a href="http://127.0.0.1:8082/v2#panel">Abrir el panel de seguridad →</a></section>
<section><small>VERSIÓN HISTÓRICA · ARCHIVADA</small><h2>OMEGA v1</h2><p>La versión 1.5.6 quedó como referencia histórica. Su código se conserva en GitHub.</p>
<a href="https://github.com/anicolas1985/omega/tree/archive/omega-legacy-pre-v2-20261122">Consultar el código archivado →</a></section>
<section><small>EN DISEÑO</small><h2>OMEGA v3</h2><p>Portada ejecutiva de la rama productiva y carga guiada con selección de análisis por componente. Pendientes de despliegue.</p></section>
</main></html>
HTML
cat > "$HOME/.config/systemd/user/omega-versiones.service" <<EOF
[Unit]
Description=OMEGA portal de versiones en loopback
[Service]
WorkingDirectory=$PORTAL
ExecStart=$(command -v python3) -m http.server 8085 --bind 127.0.0.1
Restart=on-failure
RestartSec=5
[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable omega-versiones.service
systemctl --user restart omega-versiones.service
curl --noproxy '*' --retry 8 --retry-connrefused --retry-delay 1 -fsS --max-time 5 http://127.0.0.1:8085/ | cmp - "$PORTAL/index.html"
echo "Portal de versiones verificado en http://127.0.0.1:8085/"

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
