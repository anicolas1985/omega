#!/usr/bin/env bash
# Prueba opt-in de worker v2. NO modifica el Deployment de OMEGA 1.5.6.
set -Eeuo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CTX="k3d-security-lab"
NS="omega-poc"
PAQUETE="${1:-}"
[[ -n "$PAQUETE" && -d "$PAQUETE" ]] || { echo "Uso: $0 CARPETA_CON_imagenes-v2.json_y_worker-image.txt" >&2; exit 2; }
command -v python3 >/dev/null && command -v kubectl >/dev/null || { echo "Faltan python3 o kubectl" >&2; exit 2; }
kubectl --context "$CTX" get node >/dev/null
kubectl --context "$CTX" -n "$NS" get deployment omega >/dev/null
kubectl --context "$CTX" -n "$NS" get secret omega-ghcr >/dev/null
[[ "$(kubectl --context "$CTX" -n "$NS" get pvc omega-datos -o jsonpath='{.status.phase}')" == "Bound" ]] || {
  echo "PVC omega-datos no está Bound" >&2; exit 2;
}
# El disco de Ganimede debe conservar al menos 8 GiB libres antes de empezar.
free_kb="$(df -Pk / | awk 'NR==2 {print $4}')"
if [[ ! "$free_kb" =~ ^[0-9]+$ ]] || (( free_kb < 8 * 1024 * 1024 )); then
  echo "Disco insuficiente: menos de 8 GiB libres" >&2
  exit 2
fi

readarray -t checks < <(python3 - "$PAQUETE/imagenes-v2.json" "$PAQUETE/worker-image.txt" <<'PY'
import json, pathlib, re, sys
images = json.loads(pathlib.Path(sys.argv[1]).read_text())
if set(images) != {"cdxgen", "semgrep", "trivy"}:
    raise SystemExit("Artifact inválido: faltan motores o existen extras")
for key, val in images.items():
    p = "ghcr.io/anicolas1985/omega-v2-" + key + "@sha256:"
    if not isinstance(val, str) or not val.startswith(p) or not re.fullmatch(r"[a-f0-9]{64}", val[len(p):]):
        raise SystemExit("Digest motor inválido: " + key)
worker = pathlib.Path(sys.argv[2]).read_text().strip()
p = "ghcr.io/anicolas1985/omega-v2-worker@sha256:"
if not worker.startswith(p) or not re.fullmatch(r"[a-f0-9]{64}", worker[len(p):]):
    raise SystemExit("Digest worker inválido")
print(worker)
PY
)
WORKER_IMAGE="${checks[0]:-}"
[[ "$WORKER_IMAGE" == ghcr.io/anicolas1985/omega-v2-worker@sha256:* ]] || {
  echo "No se pudo verificar la imagen del worker" >&2; exit 2;
}

EVALUACION="poc-$(date -u +%Y%m%d%H%M%S)"
RELEASE="omega-v2-release-$EVALUACION"
JOB="omega-v2-$EVALUACION"
kubectl --context "$CTX" apply -f "$DIR/worker-rbac.yaml"
kubectl --context "$CTX" -n "$NS" create configmap "$RELEASE" --from-file="release.json=$PAQUETE/imagenes-v2.json"
python3 - "$EVALUACION" "$RELEASE" "$WORKER_IMAGE" "$NS" "$JOB" <<'PY' | kubectl --context "$CTX" -n "$NS" create -f -
import json, sys
evaluation, release, image, namespace, name = sys.argv[1:]
job = {
  "apiVersion": "batch/v1", "kind": "Job",
  "metadata": {"name": name, "namespace": namespace,
               "labels": {"app.kubernetes.io/name": "omega-v2-worker",
                          "omega-evaluacion": evaluation}},
  "spec": {
    "backoffLimit": 0,
    "activeDeadlineSeconds": 5400,
    "ttlSecondsAfterFinished": 86400,
    "template": {
      "spec": {
        "restartPolicy": "Never",
        "serviceAccountName": "omega-v2-worker",
        "automountServiceAccountToken": True,
        "imagePullSecrets": [{"name": "omega-ghcr"}],
        "securityContext": {"runAsUser": 10001, "runAsGroup": 10001,
                            "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{
          "name": "worker", "image": image, "imagePullPolicy": "IfNotPresent",
          "args": ["--repo", "demo", "--evaluacion", evaluation, "--preparar-demo", "--paralelo", "2"],
          "securityContext": {
            "readOnlyRootFilesystem": True, "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]}},
          "resources": {
            "requests": {"cpu": "100m", "memory": "128Mi"},
            "limits": {"cpu": "1", "memory": "512Mi"}},
          "volumeMounts": [
            {"name": "datos", "mountPath": "/datos"},
            {"name": "release", "mountPath": "/opt/omega-v2/release.json",
             "subPath": "release.json", "readOnly": True},
            {"name": "tmp", "mountPath": "/tmp"}],
        }],
        "volumes": [
          {"name": "datos", "persistentVolumeClaim": {"claimName": "omega-datos"}},
          {"name": "release", "configMap": {"name": release}},
          {"name": "tmp", "emptyDir": {"sizeLimit": "128Mi"}}],
      }
    }
  }
}
print(json.dumps(job))
PY
echo "PoC iniciada: $JOB"
echo "Ver Pods:  kubectl -n omega-poc get jobs,pods"
echo "Logs:      kubectl -n omega-poc logs job/$JOB --follow"
echo "Evidencia: /datos/evaluaciones/$EVALUACION/resumen.json (dentro del PVC)"
echo "La aplicación OMEGA 1.5.6 y su Argo CD Application no fueron reemplazadas."
