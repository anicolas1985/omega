"""Colector Control Health de Kubernetes: corre en un Job con ServiceAccount de solo lectura.

Consulta la API del clúster autorizado, evalúa los controles del catálogo por namespace y
entrega el resultado al Core con la credencial de un solo uso de la ejecución. No modifica
nada: solo verbos get/list.
"""
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
CONTROLS = json.loads((BASE / "catalog" / "k8s_controls.json").read_text(encoding="utf-8"))
SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
TOKEN_FILE = Path(os.environ.get("ARGUS_EXECUTION_TOKEN_FILE", "/run/argus-execution/token"))
CORE = os.environ.get("ARGUS_CORE_URL", "http://argus-core.argus-system.svc.cluster.local:18082")
VERSION = "argus-k8s-control-health/2"


def now():
    return datetime.now(timezone.utc).isoformat()


class Kube:
    def __init__(self):
        host = os.environ["KUBERNETES_SERVICE_HOST"]
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        self.base = f"https://{host}:{port}"
        self.token = (SA_DIR / "token").read_text().strip()
        self.ctx = ssl.create_default_context(cafile=str(SA_DIR / "ca.crt"))

    def get(self, path):
        req = urllib.request.Request(self.base + path, headers={"Authorization": "Bearer " + self.token})
        with urllib.request.urlopen(req, context=self.ctx, timeout=30) as resp:
            return json.loads(resp.read())


def containers(pod):
    spec = pod.get("spec", {})
    return (spec.get("initContainers") or []) + (spec.get("containers") or [])


def pod_name(pod):
    return pod.get("metadata", {}).get("name", "?")


def owner_is_completed(pod):
    return pod.get("status", {}).get("phase") in ("Succeeded", "Failed")


def violators(pods, predicate):
    found = []
    for pod in pods:
        if owner_is_completed(pod):
            continue
        for c in containers(pod):
            if not predicate(pod, c):
                found.append(pod_name(pod) + "/" + c.get("name", "?"))
    return found


def summarize(items, ok_text="todos cumplen"):
    if not items:
        return ok_text
    return "incumplen: " + ", ".join(sorted(items)[:20]) + (" (+%d)" % (len(items) - 20) if len(items) > 20 else "")


def pod_security_ctx(pod):
    return pod.get("spec", {}).get("securityContext") or {}


TOKEN_ACCOUNTS = {
    ("argus-system", "argus-executor"),
    ("argus-exec", "argus-collector"),
    ("omega-system", "omega-v2-worker"),
}


def token_declared(ns, pod):
    return (pod.get("metadata", {}).get("labels", {}).get("argus.io/requires-api-token") == "true"
            and (ns, pod.get("spec", {}).get("serviceAccountName")) in TOKEN_ACCOUNTS)


def evaluate_namespace(ns, namespace_obj, netpols, quotas, pods):
    """Devuelve las observaciones del namespace. Función pura para poder probarla sin clúster."""
    labels = namespace_obj.get("metadata", {}).get("labels") or {}
    running = [p for p in pods if not owner_is_completed(p)]
    observed = {}
    observed["ns-psa-restricted"] = labels.get("pod-security.kubernetes.io/enforce") or "sin etiqueta"
    deny = [n for n in netpols
            if (n.get("spec", {}).get("podSelector") or {}) == {}
            and set(n.get("spec", {}).get("policyTypes") or []) >= {"Ingress", "Egress"}
            and not n.get("spec", {}).get("ingress") and not n.get("spec", {}).get("egress")]
    observed["ns-networkpolicy-default-deny"] = "presente" if deny else "ausente"
    observed["ns-resourcequota"] = "presente" if quotas else "ausente"

    def nonroot(pod, c):
        sc = c.get("securityContext") or {}
        return sc.get("runAsNonRoot", pod_security_ctx(pod).get("runAsNonRoot")) is True
    observed["pod-run-as-non-root"] = summarize(violators(pods, nonroot))
    observed["pod-readonly-rootfs"] = summarize(violators(
        pods, lambda p, c: (c.get("securityContext") or {}).get("readOnlyRootFilesystem") is True))
    observed["pod-no-privilege-escalation"] = summarize(violators(
        pods, lambda p, c: (c.get("securityContext") or {}).get("allowPrivilegeEscalation") is False))
    observed["pod-capabilities-drop-all"] = summarize(violators(
        pods, lambda p, c: "ALL" in (((c.get("securityContext") or {}).get("capabilities") or {}).get("drop") or [])))
    host = []
    for pod in running:
        spec = pod.get("spec", {})
        if spec.get("hostNetwork") or spec.get("hostPID") or spec.get("hostIPC") or any(
                "hostPath" in v for v in spec.get("volumes") or []):
            host.append(pod_name(pod))
    observed["pod-no-host-access"] = summarize(host)
    observed["image-pinned-digest"] = summarize(violators(pods, lambda p, c: re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", c.get("image", ""))))
    tokens = [pod_name(p) for p in running
              if p.get("spec", {}).get("automountServiceAccountToken") is not False
              and not token_declared(ns, p)]
    observed["pod-no-sa-token"] = summarize(tokens)
    result = []
    for control in CONTROLS["controls"]:
        value = observed[control["id"]]
        status = "ok" if value == control["expected"] else "deviation"
        if control["scope"] == "pods" and not running:
            status, value = "not_evaluated", "sin pods en ejecución"
        result.append({"asset": "k8s:" + ns, "control_id": control["id"], "control": control["name"],
                       "expected": control["expected"], "observed": value, "status": status,
                       "evidence": json.dumps({"namespace": ns, "pods": len(running),
                                               "networkpolicies": len(netpols), "resourcequotas": len(quotas),
                                               "observado": value}, ensure_ascii=False)})
    return result


def collect(namespaces):
    kube = Kube()
    observations, errors = [], []
    for ns in namespaces:
        try:
            ns_obj = kube.get(f"/api/v1/namespaces/{ns}")
            netpols = kube.get(f"/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies").get("items", [])
            quotas = kube.get(f"/api/v1/namespaces/{ns}/resourcequotas").get("items", [])
            pods = kube.get(f"/api/v1/namespaces/{ns}/pods").get("items", [])
            observations.extend(evaluate_namespace(ns, ns_obj, netpols, quotas, pods))
        except Exception as exc:  # una falla de acceso se informa, nunca se convierte en "ok"
            errors.append({"asset": "k8s:" + ns, "error": type(exc).__name__ + ": " + str(exc)[:200]})
            for control in CONTROLS["controls"]:
                observations.append({"asset": "k8s:" + ns, "control_id": control["id"],
                                     "control": control["name"], "expected": control["expected"],
                                     "observed": "", "status": "error",
                                     "evidence": "colección fallida: " + type(exc).__name__})
    return observations, errors


def main(run=collect, tool="k8s-control-health", version=VERSION):
    if len(sys.argv) != 2 or not sys.argv[1].startswith("exe-"):
        raise SystemExit("Uso: collector.py EXECUTION_ID")
    execution = sys.argv[1]
    namespaces = [n for n in os.environ.get("ARGUS_SCOPE", "").split(",") if n]
    started = now()
    try:
        observations, errors = run(namespaces)
    except Exception as exc:  # p. ej. sin token o sin acceso al API server: se informa como error
        print("Colección fallida:", type(exc).__name__, str(exc)[:200], flush=True)
        observations, errors = [], [{"asset": "*", "error": type(exc).__name__ + ": " + str(exc)[:200]}]
    payload = json.dumps({"execution": execution, "tool": tool, "tool_version": version,
                          "started": started, "finished": now(), "scope": namespaces,
                          "observations": observations, "errors": errors}, ensure_ascii=False).encode()
    req = urllib.request.Request(CORE + f"/internal/v1/executions/{execution}/result", data=payload,
                                 method="POST", headers={"Content-Type": "application/json",
                                 "Authorization": "Bearer " + TOKEN_FILE.read_text().strip()})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            print("Resultado entregado:", resp.status, len(observations), "observaciones,", len(errors), "errores")
    except urllib.error.HTTPError as exc:
        print("Core rechazó el resultado: HTTP", exc.code, exc.read()[:200].decode("utf-8", "replace"), flush=True)
        raise SystemExit(3)
    except OSError as exc:
        print("Sin conexión con ARGUS Core:", type(exc).__name__, str(exc)[:200], flush=True)
        raise SystemExit(4)
    for err in errors:
        print("Error de colección:", err["asset"], err["error"][:200], flush=True)


if __name__ == "__main__":
    main()
