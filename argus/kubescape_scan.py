"""Evaluación offline de pods desplegados en namespaces autorizados."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from collector import Kube, main

VERSION = "Kubescape 4.0.21 · NSA d5f079fb"
# Solo controles aplicables a los manifiestos de Pods recolectados.
POD_CONTROLS = {"C-0009", "C-0013", "C-0016", "C-0017", "C-0038", "C-0041", "C-0044"}


def scan(namespace, pods):
    if not pods:
        return [{"asset": "k8s:" + namespace, "control_id": "scope", "control": "Pods desplegados",
                 "expected": "Pods evaluables", "observed": "Sin Pods", "status": "not_evaluated",
                 "evidence": "Inventario Kubernetes vacío"}]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        inputs = root / "pods"
        inputs.mkdir()
        for i, pod in enumerate(pods):
            obj = {"kind": "Pod", "apiVersion": "v1", "metadata": {"namespace": namespace,
                   "name": pod["metadata"]["name"]}, "spec": pod["spec"]}
            (inputs / f"{i}.yaml").write_text(json.dumps(obj))
        report = root / "report.xml"
        subprocess.run(["kubescape", "scan", "framework", "nsa", str(inputs), "--keep-local",
                        "--use-from", "/opt/argus/nsa.json", "--format", "junit", "--output", str(report)],
                       cwd=tmp, env={"PATH": os.environ["PATH"], "HOME": tmp, "TMPDIR": tmp,
                                     "KS_CACHE_DIR": tmp}, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=180)
        raw = report.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        observations = []
        for case in ET.fromstring(raw).iter("testcase"):
            code = case.get("classname", "").rsplit("/", 1)[-1]
            if code not in POD_CONTROLS:
                continue
            state = "ok"
            for marker, status in (("error", "error"), ("failure", "deviation"), ("skipped", "not_evaluated")):
                if case.find(marker) is not None:
                    state = status
                    break
            observations.append({"asset": "k8s:" + namespace, "control_id": code, "control": case.get("name", code),
                                 "expected": "Cumplimiento del control NSA en Pods", "observed": state,
                                 "status": state, "evidence": f"{len(pods)} Pods; reporte JUnit SHA-256 {digest}"})
        if not observations:
            raise ValueError("El informe no contiene controles aplicables a Pods")
        return observations


def collect(namespaces):
    kube = Kube()
    results, errors = [], []
    for namespace in namespaces:
        try:
            pods = kube.get(f"/api/v1/namespaces/{namespace}/pods")["items"]
            results.extend(scan(namespace, pods))
        except (OSError, ValueError, KeyError, ET.ParseError, subprocess.SubprocessError) as exc:
            errors.append({"asset": "k8s:" + namespace, "error": type(exc).__name__})
    return results, errors


if __name__ == "__main__":
    main(collect, "kubescape", VERSION)
