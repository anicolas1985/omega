"""Ejecutor ARGUS: separado del Core, crea Jobs acotados en argus-exec para ejecuciones en cola.

El Core no tiene token de Kubernetes. Este proceso sí, pero su Role solo permite Jobs, Secrets y
lectura de Pods dentro de argus-exec. El Job del colector usa otra ServiceAccount, de solo lectura.
"""
import base64
import json
import os
import re
import signal
import ssl
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import recipes
import app

NS = "argus-exec"
SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
IMAGE = os.environ.get("ARGUS_IMAGE", "")
IMAGE_RE = re.compile(r"^ghcr\.io/anicolas1985/argus@sha256:[0-9a-f]{64}$")
TIMEOUT = int(os.environ.get("ARGUS_EXECUTION_TIMEOUT", "600"))
STOP = threading.Event()
TOOLS = {key: {"script": script, "service_account": recipes.ACCOUNT} for key, script in recipes.SCRIPTS.items()}


class Kube:
    def __init__(self):
        self.base = "https://%s:%s" % (os.environ["KUBERNETES_SERVICE_HOST"],
                                       os.environ.get("KUBERNETES_SERVICE_PORT", "443"))
        self.ctx = ssl.create_default_context(cafile=str(SA_DIR / "ca.crt"))

    def call(self, method, path, body=None):
        token = (SA_DIR / "token").read_text().strip()
        req = urllib.request.Request(self.base + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": "Bearer " + token,
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=30) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return {"_missing": True}
            raise


def job_spec(execution_id, tool, scope, image, timeout=None, unbuffered=False):
    spec = recipes.recipe(tool, timeout, unbuffered)
    labels = {"app.kubernetes.io/part-of": "argus", "argus-role": "collector",
              "argus-execution": execution_id,
              # Excepción declarada: el colector necesita su token de solo lectura para consultar la API.
              "argus.io/requires-api-token": "true"}
    return {
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"name": "argus-" + execution_id, "namespace": NS, "labels": labels},
        "spec": {"backoffLimit": 0, "activeDeadlineSeconds": spec["timeout"], "ttlSecondsAfterFinished": 3600,
                 "template": {"metadata": {"labels": labels}, "spec": {
                     "restartPolicy": "Never",
                     "serviceAccountName": spec["service_account"],
                     "automountServiceAccountToken": True,
                     # fsGroup: sin él, el Secret montado queda root:root 0440 y el colector no lee su credencial.
                     "securityContext": {"runAsNonRoot": True, "runAsUser": 12002, "runAsGroup": 12002,
                                         "fsGroup": 12002, "seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [{
                         "name": "collector", "image": image, "imagePullPolicy": "Never",
                         "command": [*spec["argv"][:-1], execution_id],
                         "env": [{"name": "ARGUS_SCOPE", "value": ",".join(scope)}],
                         "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                             "capabilities": {"drop": ["ALL"]}},
                         "resources": {"requests": {"cpu": "50m", "memory": "64Mi"},
                                       "limits": {"cpu": "500m", "memory": "256Mi"}},
                         "volumeMounts": [{"name": "credential", "mountPath": "/run/argus-execution",
                                           "readOnly": True},
                                          {"name": "tmp", "mountPath": "/tmp"}]}],
                     "volumes": [{"name": "credential",
                                  "secret": {"secretName": "argus-" + execution_id, "defaultMode": 0o440}},
                                 {"name": "tmp", "emptyDir": {"sizeLimit": "32Mi"}}]}}}}


def secret_spec(execution_id, token):
    return {"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
            "metadata": {"name": "argus-" + execution_id, "namespace": NS,
                         "labels": {"app.kubernetes.io/part-of": "argus", "argus-execution": execution_id}},
            "data": {"token": base64.b64encode(token.encode()).decode()}}


def collector_log(kube, job_name):
    """Últimas líneas del colector (no imprime credenciales) para diagnosticar fallas."""
    try:
        pods = kube.call("GET", f"/api/v1/namespaces/{NS}/pods?labelSelector=job-name%3D{job_name}").get("items", [])
        if not pods:
            return "sin Pod"
        name = pods[0]["metadata"]["name"]
        req = urllib.request.Request(kube.base + f"/api/v1/namespaces/{NS}/pods/{name}/log?tailLines=8",
                                     headers={"Authorization": "Bearer " + (SA_DIR / "token").read_text().strip()})
        with urllib.request.urlopen(req, context=kube.ctx, timeout=15) as resp:
            text = resp.read()[-600:].decode("utf-8", "replace")
        print("ARGUS ejecutor: log de", name, text, flush=True)
        return " | ".join(line.strip() for line in text.splitlines() if line.strip())[-250:]
    except Exception as exc:
        return "log no disponible: " + type(exc).__name__


def run(kube, execution):
    eid, name = execution["id"], "argus-" + execution["id"]
    try:
        kube.call("POST", f"/api/v1/namespaces/{NS}/secrets", secret_spec(eid, execution["token"]))
        kube.call("POST", f"/apis/batch/v1/namespaces/{NS}/jobs",
                  job_spec(eid, execution["tool"], json.loads(execution["scope"]), IMAGE, execution.get("timeout"), execution.get("unbuffered", False)))
        deadline = time.monotonic() + (execution.get("timeout") or TIMEOUT) + 60
        outcome = "timed_out"
        while time.monotonic() < deadline and not STOP.is_set():
            if app.execution_state(eid) in ("succeeded", "partial", "failed"):
                outcome = "reported"
                break
            status = kube.call("GET", f"/apis/batch/v1/namespaces/{NS}/jobs/{name}").get("status", {})
            if status.get("failed"):
                outcome = "failed"
                break
            time.sleep(3)
        if outcome != "reported":
            # Si el Job terminó sin entregar resultado, la ejecución no se da por buena.
            app.finish_execution(eid, "timed_out" if outcome == "timed_out" else "failed",
                                 "El colector no entregó resultado (" + outcome + "): " + collector_log(kube, name))
    except urllib.error.HTTPError as exc:
        detail = exc.read()[:300].decode("utf-8", "replace")
        print("ARGUS ejecutor:", eid, "HTTP", exc.code, detail, flush=True)
        app.finish_execution(eid, "failed", f"API Kubernetes HTTP {exc.code}: {detail[:200]}")
    except Exception as exc:
        print("ARGUS ejecutor:", eid, type(exc).__name__, str(exc)[:300], flush=True)
        app.finish_execution(eid, "failed", "Fallo del ejecutor: " + type(exc).__name__ + ": " + str(exc)[:200])
    finally:
        for path in (f"/apis/batch/v1/namespaces/{NS}/jobs/{name}?propagationPolicy=Background",
                     f"/api/v1/namespaces/{NS}/secrets/{name}"):
            try:
                kube.call("DELETE", path)
            except Exception as exc:
                print("ARGUS ejecutor: limpieza pendiente", name, type(exc).__name__, flush=True)


def main():
    if not IMAGE_RE.fullmatch(IMAGE):
        raise SystemExit("ARGUS_IMAGE debe ser la imagen ARGUS fijada por digest")
    with app.database():
        pass
    app.recover_executions()
    kube = Kube()
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    print("ARGUS ejecutor: atendiendo ejecuciones en", NS, flush=True)
    threads = {}
    while not STOP.is_set():
        threads = {k: t for k, t in threads.items() if t.is_alive()}
        if len(threads) < 2:
            execution = app.claim_execution()
            if execution:
                t = threading.Thread(target=run, args=(kube, execution), daemon=True)
                threads[execution["id"]] = t
                t.start()
                continue
        STOP.wait(2)
    for t in threads.values():
        t.join(timeout=30)


if __name__ == "__main__":
    main()
