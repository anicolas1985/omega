"""Cliente de ejecución en omega-exec, con lectura del Service interno del Core."""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import config
from .engines import CHECKOV_NATIVE_IMAGE, CONTRACTS, scan_command

NS = config.NS_EXEC
API = "/apis/batch/v1/namespaces/" + NS + "/jobs"
PVC = "/api/v1/namespaces/" + NS + "/persistentvolumeclaims"
SECRET = "/api/v1/namespaces/" + NS + "/secrets"
PODS = "/api/v1/namespaces/" + NS + "/pods"
CORE_SERVICES = "/api/v1/namespaces/" + config.NS_SYSTEM + "/services"
SVC = Path("/var/run/secrets/kubernetes.io/serviceaccount")


class Kubernetes:
    def __init__(self):
        self.ctx = ssl.create_default_context(cafile=str(SVC / "ca.crt"))
        host = os.environ["KUBERNETES_SERVICE_HOST"]
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        self.root = "https://" + host + ":" + port

    def request(self, method: str, path: str, payload: dict | None = None,
                content_type: str = "application/json", timeout: int = 20) -> dict:
        # El kubelet renueva la credencial montada aunque el Worker siga en ejecución.
        token = (SVC / "token").read_text().strip()
        req = urllib.request.Request(
            self.root + path, method=method,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={"Authorization": "Bearer " + token, "Content-Type": content_type})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=timeout) as response:
                body = response.read(2 * 1024 * 1024)
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {"_missing": True}
            raise

    def request_text(self, path: str, limit: int = 16384) -> str:
        token = (SVC / "token").read_text().strip()
        req = urllib.request.Request(self.root + path, method="GET", headers={"Authorization": "Bearer " + token})
        with urllib.request.urlopen(req, context=self.ctx, timeout=20) as response:
            return response.read(limit).decode("utf-8", "replace")

    def create(self, collection: str, obj: dict) -> dict:
        return self.request("POST", collection, obj)

    def get(self, collection: str, name: str) -> dict:
        return self.request("GET", collection + "/" + name)

    def offline_bases_ready(self) -> bool:
        claim = self.get(PVC, "omega-bases-offline")
        if claim.get("_missing"):
            return False  # Compatibilidad con imágenes anteriores a la instalación local.
        if claim.get("status", {}).get("phase") != "Bound" or claim.get("metadata", {}).get("deletionTimestamp"):
            raise RuntimeError("El PVC de bases offline no está disponible")
        return True

    def core_service_url(self) -> str:
        """Obtiene la dirección vigente del Service, independiente de DNS y del Pod del Core."""
        spec = self.get(CORE_SERVICES, "omega-core").get("spec", {})
        address = ipaddress.ip_address(spec.get("clusterIP"))
        port = next((p["port"] for p in spec.get("ports", []) if p.get("name") == "http"), None)
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Service de OMEGA sin puerto HTTP válido")
        host = f"[{address}]" if address.version == 6 else str(address)
        return f"http://{host}:{port}"

    def delete(self, collection: str, name: str) -> None:
        self.request("DELETE", collection + "/" + name,
                     {"apiVersion": "v1", "kind": "DeleteOptions",
                      "propagationPolicy": "Foreground"})

    def list(self, collection: str, selector: str) -> list[dict]:
        path = collection + "?labelSelector=" + urllib.parse.quote(selector, safe="")
        return self.request("GET", path).get("items", [])

    def wait_job(self, name: str, *, timeout: int = 1800, cancelled=lambda: False, tick=lambda: None,
                 before_timeout_delete=lambda: None) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            tick()
            if cancelled():
                self.delete(API, name)
                return "cancelled"
            obj = self.get(API, name)
            if obj.get("_missing"):
                return "missing"
            status = obj.get("status", {})
            if status.get("succeeded", 0):
                return "succeeded"
            if status.get("failed", 0):
                return "failed"
            time.sleep(3)
        before_timeout_delete()
        self.delete(API, name)
        return "timed_out"

    def log_tail(self, name: str) -> str:
        """Últimas líneas del contenedor que falló, limpias y acotadas. Vacío si el Pod ya no existe o no se puede leer."""
        from .registro_motor import LINEAS, limpiar
        try:
            pods = self.list(PODS, "batch.kubernetes.io/job-name=" + name)
            for pod in pods[:1]:
                statuses = (pod.get("status", {}).get("initContainerStatuses", []) or []) + (
                    pod.get("status", {}).get("containerStatuses", []) or [])
                failed = [c for c in statuses if ((c.get("state") or {}).get("terminated") or
                                                  (c.get("lastState") or {}).get("terminated") or {}).get("exitCode") not in (None, 0)]
                container = urllib.parse.quote(str((failed or statuses or [{}])[0].get("name", "")), safe="")
                query = "?tailLines=" + str(LINEAS * 2) + "&limitBytes=16384" + ("&container=" + container if container else "")
                return limpiar(self.request_text(PODS + "/" + urllib.parse.quote(pod["metadata"]["name"], safe="") + "/log" + query))
        except Exception:
            return ""
        return ""

    def exit_code(self, name: str) -> int | None:
        """Interfaz común con el ejecutor Docker."""
        return self.pod_result(name)[0]

    def pod_result(self, name: str) -> tuple[int | None, dict]:
        """Mide hasta el instante observado. Startup incluye descarga, montaje e init."""
        try:
            pods = self.list(PODS, "batch.kubernetes.io/job-name=" + name)
        except Exception:
            return None, {}
        if not pods:
            return None, {}
        pod = pods[0]
        status = pod.get("status", {})
        scheduled = next((c.get("lastTransitionTime") for c in status.get("conditions") or []
                          if c.get("type") == "PodScheduled" and c.get("status") == "True"), None)
        state = ((status.get("containerStatuses") or [{}])[0].get("state") or {})
        container = state.get("terminated") or state.get("running") or {}
        code = container.get("exitCode")
        now = datetime.now(timezone.utc)
        timings = {}
        for phase, begin, end in (
            ("scheduling", pod.get("metadata", {}).get("creationTimestamp"), scheduled),
            ("startup", scheduled, container.get("startedAt")),
            ("running", container.get("startedAt"), container.get("finishedAt")),
        ):
            if begin and (end or not container.get("startedAt") or "running" in state):
                try:
                    seconds = ((datetime.fromisoformat(end) if end else now) - datetime.fromisoformat(begin)).total_seconds()
                except (ValueError, TypeError):
                    continue
                timings[phase] = max(0, round(seconds, 2))
        return code if isinstance(code, int) else None, timings

    def job_diagnostic(self, name: str) -> str:
        """Estado de Job y Pod; no recupera logs, mensajes arbitrarios ni secretos."""
        notes = []
        try:
            job = self.get(API, name)
            for condition in job.get("status", {}).get("conditions", [])[:3]:
                if condition.get("status") == "True" and condition.get("type") == "Failed":
                    notes.append("job:failed:" + str(condition.get("reason", "unknown"))[:36])
        except Exception:
            notes.append("job_status_unavailable")
        try:
            pods = self.list(PODS, "batch.kubernetes.io/job-name=" + name)
        except Exception:
            return "; ".join(notes + ["pod_status_unavailable"])[:300]
        for pod in pods[:3]:
            status = pod.get("status", {})
            for condition in status.get("conditions") or []:
                if (condition.get("type") == "PodScheduled" and condition.get("status") == "False"
                        and condition.get("reason") == "Unschedulable"):
                    notes.append("pod:Unschedulable")
                    message = str(condition.get("message", "")).lower()
                    for phrase, marker, _ in SCHEDULING_CAUSES:
                        if phrase in message:
                            notes.append("scheduler:" + marker)
                    break
            statuses = (status.get("initContainerStatuses", []) or []) + (
                status.get("containerStatuses", []) or [])
            for item in statuses:
                container = str(item.get("name", "container"))[:32]
                for prefix, state in (("", item.get("state") or {}),
                                      ("last:", item.get("lastState") or {})):
                    waiting = state.get("waiting")
                    terminated = state.get("terminated")
                    if "running" in state:
                        notes.append(container + ":" + prefix + "running")
                    if waiting:
                        notes.append(container + ":" + prefix + "waiting:" +
                                     str(waiting.get("reason", "unknown"))[:40])
                    if terminated:
                        notes.append(container + ":" + prefix +
                                     str(terminated.get("reason", "terminated"))[:40] +
                                     ":exit" + str(terminated.get("exitCode", "?")))
            if not statuses:
                notes.append("pod:" + str(status.get("phase", "unknown"))[:40])
        return explicar(notes)


    def wait_deleted(self, name: str, timeout: int = 60) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.get(API, name).get("_missing"):
                return
            time.sleep(2)
        raise RuntimeError("El Job no confirmó su eliminación: " + name)



# Solo se exponen categorías conocidas, nunca el mensaje libre del scheduler.
SCHEDULING_CAUSES = (
    ("insufficient ephemeral-storage", "ephemeral-storage", "Almacenamiento efímero insuficiente"),
    ("insufficient memory", "memory", "Sin memoria disponible para el Pod"),
    ("insufficient cpu", "cpu", "CPU insuficiente para el Pod"),
    ("unbound immediate persistentvolumeclaims", "pvc", "PVC pendiente de vinculación"),
    ("untolerated taint", "taint", "El nodo tiene un taint no tolerado"),
)

CAUSAS = tuple(("scheduler:" + marker, text) for _, marker, text in SCHEDULING_CAUSES) + (
    (":exit124", "Cortado por el plazo (timeout) del comando del control"),
    ("OOMKilled", "Sin memoria: superó el límite del contenedor"),
    ("DeadlineExceeded", "Superó el tiempo máximo del Job"),
    ("Unschedulable", "No hay nodo apto para ejecutar el Pod"),
    ("ImagePull", "No se pudo descargar la imagen"),
)


def explicar(notes: list[str]) -> str:
    """Antepone la causa en lenguaje claro al diagnóstico técnico.

    `BackoffLimitExceeded` solo indica que no quedan reintentos (backoffLimit 0); la causa real
    es el código de salida del contenedor, que se traduce cuando es reconocible.
    """
    tecnico = "; ".join(notes)
    causa = next((texto for marca, texto in CAUSAS if marca in tecnico), "")
    if not causa and "exit" in tecnico and "exit0" not in tecnico:
        causa = "La herramienta terminó con error"
    return ((causa + " · " if causa else "") + tecnico)[:300] or "no_pod_status"


def tags(eid: str, kind: str) -> dict:
    return {"app.kubernetes.io/part-of": "omega-v2",
            "omega-evaluation": eid, "omega-role": kind}


def volume_spec(eid: str, motor: str) -> dict:
    return {
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": volume_name(eid, motor), "namespace": NS,
                     "labels": tags(eid, "workspace")},
        "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": config.STORAGE_CLASS,
                 "resources": {"requests": {"storage": "1Gi"}}}}


def volume_name(eid: str, motor: str) -> str:
    return "omega-" + eid[3:] + "-" + motor


def credential_name(eid: str) -> str:
    return "omega-cred-" + eid[3:]


def secret_spec(eid: str, token: str) -> dict:
    return {"apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": credential_name(eid), "namespace": NS,
                         "labels": tags(eid, "credential")},
            "type": "Opaque",
            "data": {"token": base64.b64encode(token.encode()).decode()}}


# Motores con etapa de dependencias (red solo a registros de paquetes, omega-deps-egress) y su comando.
ETAPA_DEPS = {"dast": ["python3", "/opt/omega-dast/correr.py", "deps"],
              "dotnet": ["/opt/omega-scan", "dotnet", "deps"]}


def job_spec(eid: str, motor: str, stage: str, image: str, backend_image: str, checks=None, *, core_url=None, offline_bases=False) -> dict:
    if motor not in CONTRACTS or stage not in ("prepare", "deps", "scan", "collect"):
        raise ValueError("Motor/etapa no autorizada")
    if stage == "deps" and motor not in ETAPA_DEPS:
        raise ValueError("Solo DAST y dotnet tienen etapa de dependencias")
    name = "omega-" + eid[3:] + "-" + motor + "-" + stage
    if stage == "scan":
        cmd = scan_command(motor, checks)
        labels = tags(eid, "scanner")
        mounts = [{"name": "data", "mountPath": "/repo", "subPath": "repo", "readOnly": True},
                  {"name": "data", "mountPath": "/salida", "subPath": "out"},
                  {"name": "tmp", "mountPath": "/tmp"}]
        if motor in ETAPA_DEPS:
            # Dependencias instaladas por la etapa previa: solo lectura, sin red.
            mounts.append({"name": "data", "mountPath": "/deps", "subPath": "deps", "readOnly": True})
        # Las selecciones históricas aún usan el adaptador /opt/omega-scan.
        source_image = CHECKOV_NATIVE_IMAGE if motor == "checkov" and cmd[0] == "checkov" else image
        env = [{"name": "HOME", "value": "/tmp"},
               {"name": "TMPDIR", "value": "/tmp"},
               {"name": "SEMGREP_SEND_METRICS", "value": "off"}]
    elif stage == "deps":
        # Lee el repo (solo lectura) e instala en su subPath «deps», que el scan monta en solo lectura.
        # Red solo a los registros de paquetes (política omega-deps-egress).
        cmd = ETAPA_DEPS[motor]
        labels = tags(eid, "dependencias")
        mounts = [{"name": "data", "mountPath": "/repo", "subPath": "repo", "readOnly": True},
                  {"name": "data", "mountPath": "/deps", "subPath": "deps"},
                  {"name": "tmp", "mountPath": "/tmp"}]
        source_image = image
        env = [{"name": "HOME", "value": "/tmp"}]
    else:
        cmd = ["python3", "-m", "omega.transfer", stage, eid, motor]
        labels = tags(eid, "transfer")
        mounts = [{"name": "data", "mountPath": "/work"},
                  {"name": "credential", "mountPath": "/run/omega", "readOnly": True},
                  {"name": "tmp", "mountPath": "/tmp"}]
        source_image = backend_image
        env = [{"name": "HOME", "value": "/tmp"}]
        if core_url is not None:
            env.append({"name": "OMEGA_CORE_URL", "value": core_url})
    volumes = [{"name": "data", "persistentVolumeClaim": {"claimName": volume_name(eid,motor)}},
               {"name": "tmp", "emptyDir": {"sizeLimit": "512Mi"}}]
    if offline_bases and stage == "scan" and motor in ("trivy", "trivy-fs", "trivy-image", "grype", "osv"):
        db = "trivy" if motor.startswith("trivy") else motor
        target = "/opt/trivy-cache" if db == "trivy" else "/opt/omega-offline/" + db
        volumes.append({"name": "bases", "persistentVolumeClaim": {
            "claimName": "omega-bases-offline", "readOnly": True}})
        mounts.append({"name": "bases", "mountPath": target, "subPath": "current/" + db, "readOnly": True})
    if stage in ("prepare", "collect"):
        volumes.append({"name": "credential", "secret": {"secretName": credential_name(eid)}})
    return {
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"name": name, "namespace": NS, "labels": labels},
        "spec": {"backoffLimit": 0, "activeDeadlineSeconds": 1900,
                 "ttlSecondsAfterFinished": 3600,
                 "template": {
                     "metadata": {"labels": labels},
                     "spec": {"restartPolicy": "Never", "automountServiceAccountToken": False,
                              "imagePullSecrets": [{"name": "omega-registry"}],
                              "securityContext": {"runAsNonRoot": True,
                                                  "runAsUser": 10001, "runAsGroup": 10001,
                                                  "fsGroup": 10001,
                                                  "seccompProfile": {"type": "RuntimeDefault"}},
                              "containers": [{
                                  "name": stage, "image": source_image,
                                  "imagePullPolicy": "IfNotPresent",
                                  "command": cmd, "env": env,
                                  "securityContext": {"allowPrivilegeEscalation": False,
                                                      "readOnlyRootFilesystem": True,
                                                      "capabilities": {"drop": ["ALL"]}},
                                  # Raíz de solo lectura y /tmp con tope de 512Mi: pedir más deja Jobs sin nodo en servidores chicos.
                                  "resources": {
                                      "requests": {"cpu": "250m", "memory": "512Mi", "ephemeral-storage": "768Mi"},
                                      "limits": {"cpu": "2", "memory": "3Gi", "ephemeral-storage": "8Gi"}},
                                  "volumeMounts": mounts}],
                              "volumes": volumes}}}}


def execution_details(job):
    """Campos del Job que puede consultar la interfaz sin exponer credenciales."""
    import shlex
    spec = job["spec"]
    pod = spec["template"]["spec"]
    container = pod["containers"][0]
    security = pod["securityContext"]
    argv = [*container["command"], *container.get("args", [])]
    return {
        "command": shlex.join(argv), "image": container["image"],
        "uid": security["runAsUser"], "gid": security["runAsGroup"],
        "service_account": pod.get("serviceAccountName") or "default",
        "service_account_token": pod["automountServiceAccountToken"],
        "namespace": job["metadata"]["namespace"], "resources": container["resources"],
        "job_deadline_seconds": spec["activeDeadlineSeconds"],
        "mounts": [{"path": m["mountPath"], "read_only": m.get("readOnly", False)}
                   for m in container["volumeMounts"]],
    }
