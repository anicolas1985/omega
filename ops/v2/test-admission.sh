#!/usr/bin/env bash
# Verifica en el API server que la ServiceAccount del Worker no puede crear Jobs arbitrarios.
set -Eeuo pipefail
CTX=k3d-security-lab
k() { kubectl --context "$CTX" "$@"; }
[[ "$(hostname -s)" == ganimede ]] || exit 2

k get validatingadmissionpolicy omega-v2-worker-jobs >/dev/null
k get validatingadmissionpolicybinding omega-v2-worker-jobs >/dev/null

TOKEN="$(k -n omega-system create token omega-v2-worker --duration=10m)"
[[ -n "$TOKEN" ]] || exit 2
KUBECTL=(kubectl --context "$CTX" --token "$TOKEN" -n omega-exec)
WHO="$("${KUBECTL[@]}" auth whoami -o json | python3 -c '
import json,sys
print(json.load(sys.stdin)["status"]["userInfo"]["username"])
')"
[[ "$WHO" == system:serviceaccount:omega-system:omega-v2-worker ]] || {
  echo "No se autenticó como el Worker esperado" >&2; exit 2;
}

IMAGE="$(k -n omega-system get deployment omega-v2-core -o jsonpath='{.spec.template.spec.containers[0].image}')"
[[ "$IMAGE" =~ ^ghcr.io/anicolas1985/omega-v2-backend@sha256:[a-f0-9]{64}$ ]] || exit 2
mkjob() {
  cat <<YAML
apiVersion: batch/v1
kind: Job
metadata:
  namespace: omega-exec
  name: omega-admission-check
  labels:
    app.kubernetes.io/part-of: omega-v2
    omega-evaluation: ev-aaaaaaaaaaaaaaaaaaaa
    omega-role: ${2:-transfer}
spec:
  template:
    metadata:
      labels:
        app.kubernetes.io/part-of: omega-v2
        omega-evaluation: ev-aaaaaaaaaaaaaaaaaaaa
        omega-role: ${2:-transfer}
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        seccompProfile: {type: RuntimeDefault}
      volumes:
        - name: tmp
          emptyDir: {sizeLimit: 64Mi}
      containers:
        - name: check
          image: $1
          command: ["python3","-c","print('admission')"]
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
# El digest es sintético para probar solo admisión (dry-run; no descarga imágenes).
SCANNER="ghcr.io/anicolas1985/omega-v2-cdxgen@sha256:$(printf '%064d' 0)"
assert_denied() {
  local label="$1" denial code
  set +e
  denial="$("${KUBECTL[@]}" create --dry-run=server -f - 2>&1)"
  code=$?
  set -e
  [[ "$code" -ne 0 ]] || { echo "FALLO: $label permitido" >&2; exit 2; }
  printf '%s' "$denial" | grep -q 'omega-v2-worker-jobs' || {
    echo "Rechazo de $label no atribuible a la política: $denial" >&2; exit 2;
  }
}
echo "== Admisión positiva por rol =="
mkjob "$IMAGE" transfer | "${KUBECTL[@]}" create --dry-run=server -f - >/dev/null
mkjob "$SCANNER" scanner | "${KUBECTL[@]}" create --dry-run=server -f - >/dev/null

echo "== Casos negativos: identidad, imagen y secretos alternativos =="
mkjob 'docker.io/library/alpine:latest' transfer | assert_denied imagen-externa
mkjob "$SCANNER" transfer | assert_denied scanner-como-transfer
mkjob "$IMAGE" scanner | assert_denied backend-como-scanner
mkjob "$SCANNER" scanner |
  sed 's/emptyDir: {sizeLimit: 64Mi}/projected: {sources: [{secret: {name: muestra}}]}/' |
  assert_denied secret-proyectado
mkjob "$SCANNER" scanner |
  sed '/          volumeMounts:/i\
          env:\
            - name: TOKEN_PRUEBA\
              valueFrom:\
                secretKeyRef: {name: muestra, key: token}' |
  assert_denied secret-env
mkjob "$SCANNER" scanner |
  sed '/          volumeMounts:/i\
          envFrom:\
            - secretRef: {name: muestra}' |
  assert_denied secret-envFrom
echo "Admisión verificada: rol correcto y rutas de secretos denegadas."
