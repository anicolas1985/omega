"""Validate the admitted Pods from the Omega smoke evaluation."""
import json
import os
import re
import subprocess
import sys


def pod_controls(pod):
    spec = pod["spec"]
    pod_security = spec.get("securityContext") or {}
    containers = (spec.get("initContainers") or []) + spec["containers"]
    security = [container.get("securityContext") or {} for container in containers]
    checks = {
        "pod-run-as-non-root": all(
            ctx.get("runAsNonRoot", pod_security.get("runAsNonRoot")) is True for ctx in security
        ),
        "pod-readonly-rootfs": all(ctx.get("readOnlyRootFilesystem") is True for ctx in security),
        "pod-no-privilege-escalation": all(ctx.get("allowPrivilegeEscalation") is False for ctx in security),
        "pod-capabilities-drop-all": all(
            "ALL" in ((ctx.get("capabilities") or {}).get("drop") or []) for ctx in security
        ),
        "pod-no-host-access": (
            not any(spec.get(key) for key in ("hostNetwork", "hostPID", "hostIPC"))
            and not any("hostPath" in volume for volume in spec.get("volumes") or [])
        ),
        "image-pinned-digest": all(
            re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", container.get("image", "")) for container in containers
        ),
        "pod-no-sa-token": spec.get("automountServiceAccountToken") is False,
    }
    return {name: "ok" if passed else "deviation" for name, passed in checks.items()}


evaluation, revision = sys.argv[1:]
namespace = os.environ.get("EXEC_NS", "omega-exec")
scope = f"/api/v1/namespaces/{namespace}/pods"
url = f"{scope}?watch=true&resourceVersion={revision}&labelSelector=omega-evaluation%3D{evaluation}&timeoutSeconds=840"
seen = set()
admitted = {}
with subprocess.Popen(["kubectl", "--context", os.environ.get("KUBE_CONTEXT") or subprocess.check_output(["kubectl", "config", "current-context"], text=True).strip(), "get", "--raw", url],
                      stdout=subprocess.PIPE, text=True) as watch:
    try:
        for line in watch.stdout:
            event = json.loads(line)
            pod = event["object"]
            if event["type"] == "ERROR":
                raise RuntimeError(pod.get("reason"))
            stage = pod["spec"]["containers"][0]["name"]
            if stage in seen or stage not in {"prepare", "scan", "collect"}:
                continue
            uid = pod["metadata"]["uid"]
            phase = pod.get("status", {}).get("phase", "")
            # A short job can transition straight from Pending to Succeeded in the API.
            # Keep controls observed on the admitted pod and confirm execution by the same UID.
            if phase in ("", "Pending", "Running"):
                admitted[uid] = pod_controls(pod)
            if phase not in ("Running", "Succeeded") or uid not in admitted:
                continue
            statuses = admitted.pop(uid)
            print(json.dumps({"evaluation": evaluation, "pod": pod["metadata"]["name"],
                              "uid": uid, "stage": stage, "phase": phase, "controls": statuses}), flush=True)
            if any(v != "ok" for v in statuses.values()):
                raise SystemExit("Controles pendientes o desviados en " + stage)
            seen.add(stage)
            if len(seen) == 3:
                break
    finally:
        watch.terminate()
if len(seen) != 3:
    raise SystemExit("Falta evidencia de etapas: " + str({"prepare", "scan", "collect"} - seen))
