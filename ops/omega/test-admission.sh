#!/usr/bin/env bash
# Verifica en el API server que la ServiceAccount del Worker no puede crear Jobs arbitrarios.
# Todas las pruebas son --dry-run=server: no se crea ningún Pod ni se descarga ninguna imagen.
set -Eeuo pipefail
CTX=${KUBE_CONTEXT:-$(kubectl config current-context)}
k() { kubectl --context "$CTX" "$@"; }

k get validatingadmissionpolicy omega-worker-jobs >/dev/null
k get validatingadmissionpolicybinding omega-worker-jobs >/dev/null

TOKEN="$(k -n omega-system create token omega-worker --duration=10m)"
[[ -n "$TOKEN" ]] || exit 2
# Kubeconfig aislado solo con el token: si se mezcla con el certificado de admin, el API server
# autentica por x509 y la prueba correría como administrador.
TMPKC="$(mktemp)"; trap 'rm -f "$TMPKC"' EXIT
SERVER="$(k config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
CA_DATA="$(k config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')"
cat > "$TMPKC" <<KC
apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "$SERVER", certificate-authority-data: "$CA_DATA"}}]
users: [{name: worker, user: {token: "$TOKEN"}}]
contexts: [{name: worker, context: {cluster: c, user: worker, namespace: omega-exec}}]
current-context: worker
KC
chmod 600 "$TMPKC"
KUBECTL=(kubectl --kubeconfig "$TMPKC" -n omega-exec)
WHO="$("${KUBECTL[@]}" auth whoami -o json | python3 -c '
import json,sys
print(json.load(sys.stdin)["status"]["userInfo"]["username"])
')"
[[ "$WHO" == system:serviceaccount:omega-system:omega-worker ]] || {
  echo "No se autenticó como el Worker esperado" >&2; exit 2;
}

BACKEND="$(k -n omega-system get deployment omega-core -o jsonpath='{.spec.template.spec.containers[0].image}')"
# Registro que fija la política en su variable «registry» (única fuente en el clúster).
REGISTRY="$(k get validatingadmissionpolicy omega-worker-jobs -o jsonpath='{.spec.variables[?(@.name=="registry")].expression}' | tr -d "'")"
[[ "$REGISTRY" =~ ^[a-z0-9][a-z0-9.:/_-]*$ ]] || exit 2
[[ "$BACKEND" == "$REGISTRY"/omega-backend@sha256:* && "${BACKEND##*@sha256:}" =~ ^[a-f0-9]{64}$ ]] || exit 2
# La imagen que el Core usa de verdad: la verificación Cosign (omega-propias) rechaza un digest sin firma.
SCANNER="$(k -n omega-system exec deploy/omega-core -- python3 -c 'from omega import engines; print(engines.enabled_images()["cdxgen"])')"
[[ "$SCANNER" == "$REGISTRY"/omega-v2-cdxgen@sha256:* && "${SCANNER##*@sha256:}" =~ ^[a-f0-9]{64}$ ]] || {
  echo "El Core no informa una imagen de cdxgen válida: $SCANNER" >&2; exit 2; }
EV=ev-aaaaaaaaaaaaaaaaaaaa
SUFFIX="${EV#ev-}"
TRANSFER_CMD="[\"python3\",\"-m\",\"omega.transfer\",\"prepare\",\"$EV\",\"cdxgen\"]"
SCAN_CMD='["cdxgen","-r","--no-install-deps","-o","/salida/sbom.cdx.json","/repo"]'

# mkjob IMAGEN ROL COMANDO_JSON [CORE_URL]: Job con la misma forma que genera omega/kube.py.
mkjob() {
  local image="$1" role="$2" command="$3" credential="" core_env=""
  if [[ "$role" == transfer ]]; then
    credential="
        - name: credential
          secret: {secretName: omega-cred-$SUFFIX}"
  fi
  if [[ -n "${4:-}" ]]; then
    core_env="
            - name: OMEGA_CORE_URL
              value: \"$4\""
  fi
  cat <<YAML
apiVersion: batch/v1
kind: Job
metadata:
  namespace: omega-exec
  name: omega-admission-check
  labels:
    app.kubernetes.io/part-of: omega-v2
    omega-evaluation: $EV
    omega-role: $role
spec:
  backoffLimit: 0
  template:
    metadata:
      labels:
        app.kubernetes.io/part-of: omega-v2
        omega-evaluation: $EV
        omega-role: $role
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      imagePullSecrets:
        - name: omega-registry
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        seccompProfile: {type: RuntimeDefault}
      volumes:
        - name: data
          persistentVolumeClaim: {claimName: omega-$SUFFIX-cdxgen}
        - name: tmp
          emptyDir: {sizeLimit: 64Mi}$credential
      containers:
        - name: check
          image: $image
          command: $command
          env:
            - name: HOME
              value: /tmp$core_env
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: tmp
              mountPath: /tmp
          resources:
            requests: {cpu: 25m, memory: 64Mi}
            limits: {cpu: 100m, memory: 128Mi}
YAML
}
assert_denied() {
  local label="$1" denial code
  set +e
  denial="$("${KUBECTL[@]}" create --dry-run=server -f - 2>&1)"
  code=$?
  set -e
  [[ "$code" -ne 0 ]] || { echo "FALLO: $label permitido" >&2; exit 2; }
  grep -q 'omega-worker-jobs' <<<"$denial" || {
    echo "Rechazo de $label no atribuible a la política: $denial" >&2; exit 2;
  }
  echo "  denegado: $label"
}
echo "== Admisión positiva: forma exacta de transferencia y scanner =="
CORE_URL=http://10.43.17.29:8080
mkjob "$BACKEND" transfer "$TRANSFER_CMD" "$CORE_URL" | "${KUBECTL[@]}" create --dry-run=server -f - >/dev/null
mkjob "$SCANNER" scanner "$SCAN_CMD" | "${KUBECTL[@]}" create --dry-run=server -f - >/dev/null
echo "  permitidos: transfer y scanner con la forma del Worker"

echo "== Casos negativos =="
mkjob "$SCANNER" scanner "$SCAN_CMD" "$CORE_URL" | assert_denied scanner-con-url-del-core
mkjob 'docker.io/library/alpine:latest' transfer "$TRANSFER_CMD" | assert_denied imagen-externa
mkjob "$SCANNER" transfer "$TRANSFER_CMD" | assert_denied scanner-como-transfer
mkjob "$BACKEND" scanner "$SCAN_CMD" | assert_denied backend-como-scanner
mkjob "$BACKEND" transfer '["python3","-c","print(1)"]' | assert_denied transfer-comando-arbitrario
mkjob "$BACKEND" transfer "[\"python3\",\"-m\",\"omega.transfer\",\"prepare\",\"ev-bbbbbbbbbbbbbbbbbbbb\",\"cdxgen\"]" |
  assert_denied transfer-otra-evaluacion
mkjob "$SCANNER" scanner '["sh","-c","id"]' | assert_denied scanner-shell
mkjob "$BACKEND" transfer "$TRANSFER_CMD" | sed "s/omega-cred-$SUFFIX/omega-cred-bbbbbbbbbbbbbbbbbbbb/" |
  assert_denied secreto-de-otra-evaluacion
mkjob "$BACKEND" transfer "$TRANSFER_CMD" | sed "s/claimName: omega-$SUFFIX-cdxgen/claimName: omega-v2-state/" |
  assert_denied pvc-ajeno
mkjob "$SCANNER" scanner "$SCAN_CMD" |
  sed 's/emptyDir: {sizeLimit: 64Mi}/projected: {sources: [{secret: {name: muestra}}]}/' |
  assert_denied secret-proyectado
mkjob "$SCANNER" scanner "$SCAN_CMD" |
  sed '/              value: \/tmp/a\
            - name: TOKEN_PRUEBA\
              valueFrom:\
                secretKeyRef: {name: muestra, key: token}' |
  assert_denied secret-env
mkjob "$SCANNER" scanner "$SCAN_CMD" |
  sed '/          volumeMounts:/i\
          envFrom:\
            - secretRef: {name: muestra}' |
  assert_denied secret-envFrom
mkjob "$SCANNER" scanner "$SCAN_CMD" |
  sed '/              value: \/tmp/a\
            - name: HTTPS_PROXY\
              value: http://proxy.invalid:3128' |
  assert_denied env-no-permitida
mkjob "$SCANNER" scanner "$SCAN_CMD" |
  sed '/      containers:/i\
      initContainers:\
        - name: extra\
          image: '"$SCANNER"'\
          command: ["cdxgen","--version"]' |
  assert_denied initcontainer
mkjob "$SCANNER" scanner "$SCAN_CMD" |
  sed 's/emptyDir: {sizeLimit: 64Mi}/hostPath: {path: \/}/' |
  assert_denied hostpath
echo "Admisión verificada: forma exacta por rol; comandos, secretos, volúmenes y variables ajenos denegados."
