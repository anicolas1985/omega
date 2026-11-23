"""Validación estática de los recursos ARGUS. No se conecta al clúster."""
from pathlib import Path
import re
import yaml

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "infra/k8s/argus-system"
K = yaml.safe_load((BASE / "kustomization.yaml").read_text(encoding="utf-8"))
paths = K["resources"]
assert len(paths) == len(set(paths)), "Entradas repetidas"
docs = []
for path in paths:
    f = BASE / path
    assert f.is_file(), f"Falta recurso {f}"
    docs.extend(d for d in yaml.safe_load_all(f.read_text(encoding="utf-8")) if d)
assert all(d.get("metadata", {}).get("namespace", "argus-system") in ("argus-system", "argus-exec") for d in docs)
kind_index = {(d["kind"], d["metadata"]["name"]): d for d in docs}
assert ("Namespace", "argus-system") in kind_index
assert ("NetworkPolicy", "default-deny") in kind_index
assert ("ResourceQuota", "argus-budget") in kind_index
assert ("PersistentVolumeClaim", "argus-state") in kind_index
assert ("Service", "argus-core") in kind_index
np = kind_index[("NetworkPolicy", "default-deny")]
assert np["spec"]["podSelector"] == {}
assert set(np["spec"]["policyTypes"]) == {"Ingress", "Egress"}
deploy = kind_index[("Deployment", "argus-core")]
spec = deploy["spec"]["template"]["spec"]
assert spec["automountServiceAccountToken"] is False
assert spec["securityContext"]["runAsNonRoot"] is True
assert spec["securityContext"]["runAsUser"] == 12002
containers = spec["containers"]
assert len(containers) == 1
core = containers[0]
assert core["securityContext"]["readOnlyRootFilesystem"] is True
assert core["securityContext"]["allowPrivilegeEscalation"] is False
assert core["securityContext"]["capabilities"]["drop"] == ["ALL"]
assert core["image"].startswith("ghcr.io/anicolas1985/argus@sha256:")
assert re.fullmatch(r"[0-9a-f]{64}", core["image"].split("@sha256:")[1])
assert core["resources"]["requests"]["memory"]
assert core["resources"]["limits"]["memory"]
keys = {e["name"]: e for e in core["env"]}
for name in ("ARGUS_API_TOKEN", "ARGUS_VIEW_TOKEN"):
    assert keys[name]["valueFrom"]["secretKeyRef"]["name"] == "argus-auth"
assert all(v["mountPath"] != "/var/run/docker.sock" for v in core["volumeMounts"])
argo = [d for d in yaml.safe_load_all((ROOT / "ops/argus/argocd-app.yaml").read_text(encoding="utf-8")) if d]
proj = next(d for d in argo if d["kind"] == "AppProject")
app = next(d for d in argo if d["kind"] == "Application")
assert app["spec"]["project"] == proj["metadata"]["name"] == "argus-blue"
assert app["spec"]["source"]["targetRevision"] == "main"
assert app["spec"]["source"]["path"] == "infra/k8s/argus-system"
assert app["spec"]["destination"]["namespace"] == "argus-system"
assert "automated" not in app["spec"].get("syncPolicy", {})
assert {x["namespace"] for x in proj["spec"]["destinations"]} == {"argus-system", "argus-exec"}
# Ejecutor: único con token; RBAC limitado a argus-exec. Colector: ClusterRole solo get/list, sin secrets.
ex = kind_index[("Deployment", "argus-executor")]["spec"]["template"]["spec"]
assert ex["serviceAccountName"] == "argus-executor" and ex["containers"][0]["securityContext"]["readOnlyRootFilesystem"]
assert ex["containers"][0]["image"] == core["image"]
assert next(e["value"] for e in ex["containers"][0]["env"] if e["name"] == "ARGUS_IMAGE") == core["image"]
role = kind_index[("Role", "argus-executor")]
assert role["metadata"]["namespace"] == "argus-exec"
cr = kind_index[("ClusterRole", "argus-collector-readonly")]
assert all(set(r["verbs"]) <= {"get", "list"} and "secrets" not in r["resources"] for r in cr["rules"])
assert ("NetworkPolicy", "default-deny") in kind_index
assert all("omega-" not in str(d) for d in docs)
print("ARGUS: validación estática de Kustomize/ArgoCD/seguridad OK.")
if core["image"].endswith("0" * 64):
    print("ARGUS: digest de bloqueo presente; desplegar sigue prohibido hasta publicar candidato.")
