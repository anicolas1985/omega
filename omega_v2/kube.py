"""Cliente Kubernetes limitado al namespace omega-exec."""
from __future__ import annotations

import base64
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

NS = "omega-exec"
API = "/apis/batch/v1/namespaces/" + NS + "/jobs"
PVC = "/api/v1/namespaces/" + NS + "/persistentvolumeclaims"
SECRET = "/api/v1/namespaces/" + NS + "/secrets"
PODS = "/api/v1/namespaces/" + NS + "/pods"
SVC = Path("/var/run/secrets/kubernetes.io/serviceaccount")


class Kubernetes:
    def __init__(self):
        self.token = (SVC / "token").read_text().strip()
        self.ctx = ssl.create_default_context(cafile=str(SVC / "ca.crt"))
        host = os.environ["KUBERNETES_SERVICE_HOST"]
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        self.root = "https://" + host + ":" + port

    def request(self, method: str, path: str, payload: dict | None = None) -> dict:
        req = urllib.request.Request(
            self.root + path, method=method,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=20) as response:
                body = response.read(2 * 1024 * 1024)
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {"_missing": True}
            raise

    def create(self, collection: str, obj: dict) -> dict:
        return self.request("POST", collection, obj)

    def get(self, collection: str, name: str) -> dict:
        return self.request("GET", collection + "/" + name)

    def delete(self, collection: str, name: str) -> None:
        self.request("DELETE", collection + "/" + name,
                     {"apiVersion": "v1", "kind": "DeleteOptions",
                      "propagationPolicy": "Foreground"})

    def list(self, collection: str, selector: str) -> list[dict]:
        path = collection + "?labelSelector=" + urllib.parse.quote(selector, safe="")
        return self.request("GET", path).get("items", [])

    def wait_job(self, name: str, *, timeout: int = 1800, cancelled=lambda: False) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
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
        self.delete(API, name)
        return "timed_out"

    def job_diagnostic(self, name: str) -> str:
        """Solo metadatos de estado y categoría de error, nunca logs ni secretos."""
        try:
            pods = self.list(PODS, "batch.kubernetes.io/job-name=" + name)
        except Exception:
            return "pod_status_unavailable"
        notes = []
        for pod in pods[:3]:
            status = pod.get("status", {})
            statuses = (status.get("initContainerStatuses", []) or []) + (
                status.get("containerStatuses", []) or [])
            for item in statuses:
                state = item.get("state", {})
                waiting = state.get("waiting")
                terminated = state.get("terminated")
                if waiting:
                    notes.append(str(item.get("name", ""))[:32] + ":waiting:" +
                                 str(waiting.get("reason", "unknown"))[:40])
                if terminated:
                    notes.append(str(item.get("name", ""))[:32] + ":" +
                                 str(terminated.get("reason", "terminated"))[:40] +
                                 ":exit" + str(terminated.get("exitCode", "?")))
            if not statuses:
                notes.append("pod:" + str(status.get("phase", "unknown"))[:40])
        return "; ".join(notes)[:180] or "no_pod_status"


    def diagnostic_logs(self, name: str, container: str = "scan") -> str:
        """Solo fixture sintético en CI: logs breves para depurar motores, no código de terceros."""
        try:
            pods = self.list(PODS, "batch.kubernetes.io/job-name=" + name)
            if not pods:
                return "no_pod"
            pod = pods[0].get("metadata", {}).get("name", "")
            if not isinstance(pod, str) or not pod.startswith("omega-"):
                return "invalid_pod"
            path = PODS + "/" + urllib.parse.quote(pod, safe="") + "/log?container=" + urllib.parse.quote(container, safe="") + "&tailLines=20&limitBytes=2000"
            req = urllib.request.Request(self.root + path, headers={
                "Authorization": "Bearer " + self.token})
            with urllib.request.urlopen(req, context=self.ctx, timeout=10) as response:
                raw = response.read(2000).decode("utf-8", errors="replace")
            return " ".join(raw.split())[:1800]
        except Exception as exc:
            return "log_unavailable:" + type(exc).__name__


    def wait_deleted(self, name: str, timeout: int = 60) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.get(API, name).get("_missing"):
                return
            time.sleep(2)
        raise RuntimeError("El Job no confirmó su eliminación: " + name)


def tags(eid: str, kind: str) -> dict:
    return {"app.kubernetes.io/part-of": "omega-v2",
            "omega-evaluation": eid, "omega-role": kind}


def volume_spec(eid: str, motor: str) -> dict:
    return {
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": volume_name(eid, motor), "namespace": NS,
                     "labels": tags(eid, "workspace")},
        "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "local-path",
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


def job_spec(eid: str, motor: str, stage: str, image: str, backend_image: str) -> dict:
    if motor not in ("cdxgen", "semgrep", "trivy") or stage not in ("prepare", "scan", "collect"):
        raise ValueError("Motor/etapa no autorizada")
    name = "omega-" + eid[3:] + "-" + motor + "-" + stage
    if stage == "scan":
        if motor == "cdxgen":
            cmd = ["cdxgen", "-r", "--no-install-deps", "-o", "/salida/sbom.cdx.json", "/repo"]
        elif motor == "semgrep":
            cmd = ["semgrep", "scan", "--config", "/reglas/omega.yml",
                   "--sarif", "--output", "/salida/semgrep.sarif",
                   "--metrics", "off", "--disable-version-check", "--quiet", "/repo"]
        else:
            cmd = ["trivy", "sbom", "--offline-scan", "--skip-db-update",
                   "--skip-java-db-update", "--skip-check-update", "--disable-telemetry",
                   "--cache-dir", "/cache", "--format", "json",
                   "--output", "/salida/trivy.json", "/repo/omega-generated-sbom.cdx.json"]
        labels = tags(eid, "scanner")
        mounts = [{"name": "data", "mountPath": "/repo", "subPath": "repo", "readOnly": True},
                  {"name": "data", "mountPath": "/salida", "subPath": "out"},
                  {"name": "tmp", "mountPath": "/tmp"}]
        source_image = image
        env = [{"name": "HOME", "value": "/tmp"},
               {"name": "TMPDIR", "value": "/tmp"},
               {"name": "SEMGREP_SEND_METRICS", "value": "off"}]
        if motor == "trivy":
            mounts.append({"name": "cache", "mountPath": "/cache"})
    else:
        cmd = ["python3", "-m", "omega_v2.transfer", stage, eid, motor]
        labels = tags(eid, "transfer")
        mounts = [{"name": "data", "mountPath": "/work"},
                  {"name": "credential", "mountPath": "/run/omega", "readOnly": True},
                  {"name": "tmp", "mountPath": "/tmp"}]
        source_image = backend_image
        env = [{"name": "HOME", "value": "/tmp"}]
    volumes = [{"name": "data", "persistentVolumeClaim": {"claimName": volume_name(eid,motor)}},
               {"name": "tmp", "emptyDir": {"sizeLimit": "512Mi"}}]
    if stage != "scan":
        volumes.append({"name": "credential", "secret": {"secretName": credential_name(eid)}})
    if motor == "trivy" and stage == "scan":
        volumes.append({"name": "cache", "emptyDir": {"sizeLimit": "1Gi"}})
    init = ([{"name": "prepare-offline-db", "image": source_image,
              "imagePullPolicy": "IfNotPresent",
              "command": ["/bin/sh", "-ec",
                          "cp -a /opt/trivy-cache/. /cache/ && test -f /cache/db/trivy.db"],
              "securityContext": {"allowPrivilegeEscalation": False,
                                  "readOnlyRootFilesystem": True,
                                  "capabilities": {"drop": ["ALL"]}},
              "resources": {"requests": {"cpu": "100m", "memory": "128Mi"},
                            "limits": {"cpu": "1", "memory": "512Mi"}},
              "volumeMounts": [{"name": "cache", "mountPath": "/cache"}]}]
            if motor == "trivy" and stage == "scan" else [])
    return {
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"name": name, "namespace": NS, "labels": labels},
        "spec": {"backoffLimit": 0, "activeDeadlineSeconds": 1900,
                 "ttlSecondsAfterFinished": 3600,
                 "template": {
                     "metadata": {"labels": labels},
                     "spec": {"restartPolicy": "Never", "automountServiceAccountToken": False,
                              "imagePullSecrets": [{"name": "omega-ghcr"}],
                              "securityContext": {"runAsNonRoot": True,
                                                  "runAsUser": 10001, "runAsGroup": 10001,
                                                  "fsGroup": 10001,
                                                  "seccompProfile": {"type": "RuntimeDefault"}},
                              "initContainers": init,
                              "containers": [{
                                  "name": stage, "image": source_image,
                                  "imagePullPolicy": "IfNotPresent",
                                  "command": cmd, "env": env,
                                  "securityContext": {"allowPrivilegeEscalation": False,
                                                      "readOnlyRootFilesystem": True,
                                                      "capabilities": {"drop": ["ALL"]}},
                                  "resources": {
                                      "requests": {"cpu": "250m", "memory": "512Mi"},
                                      "limits": {"cpu": "2", "memory": "3Gi"}},
                                  "volumeMounts": mounts}],
                              "volumes": volumes}}}}
