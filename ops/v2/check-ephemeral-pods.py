"""Evaluate admitted pods from the demo run with the same controls used by ARGUS."""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "argus"))
from collector import CONTROLS, evaluate_namespace

evaluation, revision = sys.argv[1:]
scope = "/api/v1/namespaces/omega-exec/pods"
url = f"{scope}?watch=true&resourceVersion={revision}&labelSelector=omega-evaluation%3D{evaluation}&timeoutSeconds=840"
controls = {item["id"] for item in CONTROLS["controls"] if item["scope"] == "pods"}
seen = set()
with subprocess.Popen(["kubectl", "--context", "k3d-security-lab", "get", "--raw", url],
                      stdout=subprocess.PIPE, text=True) as watch:
    try:
        for line in watch.stdout:
            event = json.loads(line)
            pod = event["object"]
            if event["type"] == "ERROR":
                raise RuntimeError(pod.get("reason"))
            if pod.get("status", {}).get("phase") != "Running":
                continue
            stage = pod["spec"]["containers"][0]["name"]
            if stage in seen or stage not in {"prepare", "scan", "collect"}:
                continue
            results = evaluate_namespace("omega-exec", {}, [], [], [pod])
            statuses = {r["control_id"]: r["status"] for r in results if r["control_id"] in controls}
            print(json.dumps({"evaluation": evaluation, "pod": pod["metadata"]["name"],
                              "uid": pod["metadata"]["uid"], "stage": stage, "controls": statuses}), flush=True)
            if set(statuses) != controls or any(v != "ok" for v in statuses.values()):
                raise SystemExit("Controles pendientes o desviados en " + stage)
            seen.add(stage)
            if len(seen) == 3:
                break
    finally:
        watch.terminate()
if len(seen) != 3:
    raise SystemExit("Falta evidencia de etapas: " + str({"prepare", "scan", "collect"} - seen))
