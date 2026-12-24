"""Evalúa la ValidatingAdmissionPolicy del Worker contra los Jobs reales de kube.py y variantes hostiles.

Requiere cel-python (fijado en CI). La prueba definitiva sigue siendo test-admission.sh contra el API server.
"""
import copy, json, os, sys
import yaml, celpy
from celpy import celtypes

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]
policy_file = sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "infra/k8s/omega-exec/job-admission.yaml")
kube_dir = sys.argv[2] if len(sys.argv) > 2 else str(ROOT)
policy = list(yaml.safe_load_all(open(policy_file)))[0]["spec"]
sys.path.insert(0, kube_dir)
from omega.kube import job_spec

def substring(s, start, end=None):
    return celtypes.StringType(str(s)[int(start):] if end is None else str(s)[int(start):int(end)])
env = celpy.Environment()
FUNCS = {"substring": substring}

def run(expr, act):
    ast = env.compile(expr)
    prog = env.program(ast, functions=FUNCS)
    return prog.evaluate(act)

def evaluate(job):
    obj = celpy.json_to_cel(json.loads(json.dumps(job)))
    act = {"object": obj, "request": celpy.json_to_cel({"userInfo": {"username": "system:serviceaccount:omega-system:omega-worker"}})}
    variables = {}
    for v in policy["variables"]:
        variables[v["name"]] = run(v["expression"], {**act, "variables": celtypes.MapType(variables)})
    act["variables"] = celtypes.MapType({celtypes.StringType(k): val for k, val in variables.items()})
    failed = []
    for i, val in enumerate(policy["validations"]):
        try:
            res = run(val["expression"], act)
            ok = (res is True) or (isinstance(res, celtypes.BoolType) and bool(res))
        except Exception:
            ok = False
        if not ok:
            failed.append(val["message"])
    return failed

EID = "ev-" + "a" * 20
# Registro de las imágenes de prueba: OMEGA_REGISTRY si viene (el CI pasa el de la política) y, si no, el que declara
# la propia política. Con un valor distinto al de la política, los Jobs reales deben quedar denegados.
REG = os.environ.get("OMEGA_REGISTRY") or next(v["expression"] for v in policy["variables"] if v["name"] == "registry").strip("'")
BACK = REG + "/omega-backend@sha256:" + "c" * 64
# Trivy corre con la imagen oficial fijada por digest (omega/engine_lock.json); la política la declara literal.
from omega.engines import TRIVY_NATIVE_IMAGE as TRIVY, SEMGREP_NATIVE_IMAGE as SEMGREP, CDXGEN_NATIVE_IMAGE as CDXGEN
IMG = {"cdxgen": CDXGEN,
       "semgrep": SEMGREP,
       "trivy": TRIVY,
       "trivy-fs": TRIVY,
       "trivy-image": TRIVY}
from omega.extended import CATALOG
IMG.update({n:REG + "/omega-v2-"+n+"@sha256:"+"a"*64 for n in CATALOG})
IMG["dast"] = REG + "/omega-v2-dast@sha256:" + "d" * 64
errors = 0
for motor in IMG:
    for stage in ("prepare", "scan", "collect") + (("deps",) if motor in ("dast", "dotnet") else ()):
        f = evaluate(job_spec(EID, motor, stage, IMG[motor], BACK, core_url="http://10.43.17.29:8080"))
        status = "PERMITIDO" if not f else "DENEGADO " + str(f)
        print("real", motor, stage, "->", status)
        errors += bool(f)

for engine in ("trivy", "trivy-fs", "trivy-image", "grype", "osv"):
    job = job_spec(EID, engine, "scan", IMG[engine], BACK, offline_bases=True)
    errors += bool(evaluate(job))
    for key, value in (("readOnly", False), ("subPath", "current/otro"), ("mountPath", "/etc")):
        bad = copy.deepcopy(job)
        bad["spec"]["template"]["spec"]["containers"][0]["volumeMounts"][-1][key] = value
        errors += not evaluate(bad)
    job["spec"]["template"]["spec"]["volumes"][-1]["persistentVolumeClaim"]["readOnly"] = False
    errors += not evaluate(job)

for selection in (["checkov-terraform"], ["checkov-secrets", "checkov-kubernetes"]):
    failures = evaluate(job_spec(EID, "checkov", "scan", IMG["checkov"], BACK, selection))
    errors += bool(failures)
    print("Checkov", selection, failures)

# Retirado el paquete omega_v2: un Job que invoque omega_v2.transfer ya no se admite.
for stage in ("prepare", "collect"):
    previo = copy.deepcopy(job_spec(EID, "cdxgen", stage, IMG["cdxgen"], BACK))
    previo["spec"]["template"]["spec"]["containers"][0]["command"][2] = "omega_v2.transfer"
    failures = evaluate(previo)
    print("omega_v2.transfer retirado", stage, "->", "DENEGADO" if failures else "PERMITIDO (error)")
    errors += not failures

def variant(name, motor, stage, mutate):
    global errors
    job = copy.deepcopy(job_spec(EID, motor, stage, IMG[motor], BACK))
    mutate(job, job["spec"]["template"]["spec"])
    f = evaluate(job)
    print("ataque", name, "->", "DENEGADO" if f else "PERMITIDO (FALLA)", (f[:1] if f else ""))
    errors += not f

c0 = lambda p: p["containers"][0]
variant("transfer-comando-arbitrario", "cdxgen", "prepare", lambda j, p: c0(p).update(command=["python3", "-c", "import os"]))
variant("transfer-otra-evaluacion", "cdxgen", "prepare", lambda j, p: c0(p)["command"].__setitem__(4, "ev-" + "b" * 20))
variant("transfer-args-extra", "cdxgen", "collect", lambda j, p: c0(p).update(args=["--x"]))
variant("transfer-secreto-ajeno", "semgrep", "prepare", lambda j, p: [v for v in p["volumes"] if v["name"] == "credential"][0]["secret"].update(secretName="omega-cred-" + "b" * 20))
variant("transfer-pvc-ajeno", "semgrep", "collect", lambda j, p: p["volumes"][0]["persistentVolumeClaim"].update(claimName="omega-" + "b" * 20 + "-semgrep"))
variant("trivy-oficial-otro-digest", "trivy", "scan", lambda j, p: c0(p).update(image="ghcr.io/aquasecurity/trivy@sha256:" + "9" * 64))
variant("trivy-otra-organizacion", "trivy", "scan", lambda j, p: c0(p).update(image="ghcr.io/evil/trivy@sha256:" + TRIVY.split(":")[1]))
variant("trivy-oficial-con-etiqueta", "trivy", "scan", lambda j, p: c0(p).update(image="ghcr.io/aquasecurity/trivy:0.76.2"))
variant("trivy-oficial-shell", "trivy", "scan", lambda j, p: c0(p).update(command=["sh", "-c", "id"]))
variant("trivy-oficial-comando-de-cdxgen", "trivy", "scan", lambda j, p: c0(p).update(command=["cdxgen", "/repo"]))
variant("cdxgen-con-imagen-oficial-de-trivy", "cdxgen", "scan", lambda j, p: c0(p).update(image=TRIVY))
variant("semgrep-oficial-otro-digest", "semgrep", "scan", lambda j, p: c0(p).update(image="docker.io/semgrep/semgrep@sha256:" + "9" * 64))
variant("semgrep-otra-organizacion", "semgrep", "scan", lambda j, p: c0(p).update(image="docker.io/evil/semgrep@sha256:" + SEMGREP.split(":")[1]))
variant("semgrep-oficial-con-etiqueta", "semgrep", "scan", lambda j, p: c0(p).update(image="docker.io/semgrep/semgrep:1.184.0"))
variant("semgrep-oficial-shell", "semgrep", "scan", lambda j, p: c0(p).update(command=["sh", "-c", "id"]))
variant("semgrep-oficial-con-comando-de-trivy", "semgrep", "scan", lambda j, p: c0(p).update(command=["trivy", "fs", "/"]))
variant("trivy-con-imagen-oficial-de-semgrep", "trivy", "scan", lambda j, p: c0(p).update(image=SEMGREP))
variant("cdxgen-oficial-otro-digest", "cdxgen", "scan", lambda j, p: c0(p).update(image="ghcr.io/cyclonedx/cdxgen@sha256:" + "9" * 64))
variant("cdxgen-otra-organizacion", "cdxgen", "scan", lambda j, p: c0(p).update(image="ghcr.io/evil/cdxgen@sha256:" + CDXGEN.split(":")[1]))
variant("cdxgen-oficial-con-etiqueta", "cdxgen", "scan", lambda j, p: c0(p).update(image="ghcr.io/cyclonedx/cdxgen:v12.8"))
variant("cdxgen-oficial-shell", "cdxgen", "scan", lambda j, p: c0(p).update(command=["sh", "-c", "id"]))
variant("cdxgen-oficial-con-comando-de-semgrep", "cdxgen", "scan", lambda j, p: c0(p).update(command=["semgrep", "scan", "/repo"]))
variant("semgrep-con-imagen-oficial-de-cdxgen", "semgrep", "scan", lambda j, p: c0(p).update(image=CDXGEN))
variant("scanner-imagen-backend", "trivy", "scan", lambda j, p: c0(p).update(image=BACK))
variant("scanner-con-secreto", "trivy", "scan", lambda j, p: p["volumes"].append({"name": "s", "secret": {"secretName": "omega-cred-" + "a" * 20}}))
variant("scanner-proyectado", "trivy", "scan", lambda j, p: p["volumes"].append({"name": "s", "projected": {"sources": [{"secret": {"name": "x"}}]}}))
variant("scanner-shell", "cdxgen", "scan", lambda j, p: c0(p).update(command=["sh", "-c", "id"]))
variant("scanner-binario-de-otra-imagen", "cdxgen", "scan", lambda j, p: c0(p).update(command=["trivy", "fs", "/"]))
variant("env-desde-secret", "semgrep", "scan", lambda j, p: c0(p)["env"].append({"name": "HOME", "valueFrom": {"secretKeyRef": {"name": "x", "key": "y"}}}))
variant("env-no-permitida", "semgrep", "scan", lambda j, p: c0(p)["env"].append({"name": "HTTPS_PROXY", "value": "http://x"}))
variant("scanner-con-url-del-core", "semgrep", "scan", lambda j, p: c0(p)["env"].append({"name": "OMEGA_CORE_URL", "value": "http://10.43.17.29:8080"}))
variant("transfer-url-desde-secret", "semgrep", "prepare", lambda j, p: c0(p)["env"].append({"name": "OMEGA_CORE_URL", "valueFrom": {"secretKeyRef": {"name": "x", "key": "y"}}}))
variant("envFrom", "semgrep", "scan", lambda j, p: c0(p).update(envFrom=[{"secretRef": {"name": "x"}}]))
variant("initContainer", "trivy", "scan", lambda j, p: p.update(initContainers=[dict(c0(p), name="i")]))
variant("hostPath", "cdxgen", "scan", lambda j, p: p["volumes"].append({"name": "h", "hostPath": {"path": "/"}}))
variant("segundo-contenedor", "cdxgen", "scan", lambda j, p: p["containers"].append(dict(c0(p), name="x")))
variant("serviceaccount", "cdxgen", "scan", lambda j, p: p.update(serviceAccountName="omega-worker"))
variant("hostNetwork", "cdxgen", "scan", lambda j, p: p.update(hostNetwork=True))
variant("sin-limites", "cdxgen", "scan", lambda j, p: c0(p)["resources"].pop("limits"))
variant("pull-secret-ajeno", "cdxgen", "scan", lambda j, p: p.update(imagePullSecrets=[{"name": "otro"}]))
variant("etiqueta-pod-distinta", "cdxgen", "scan", lambda j, p: j["spec"]["template"]["metadata"]["labels"].update({"omega-role": "transfer"}))
variant("deps-comando-arbitrario", "dast", "deps", lambda j, p: c0(p).update(command=["python3", "-c", "import os"]))
variant("deps-dotnet-con-comando-de-dast", "dotnet", "deps", lambda j, p: c0(p).update(command=["python3", "/opt/omega-dast/correr.py", "deps"]))
variant("deps-dotnet-con-imagen-de-grype", "dotnet", "deps", lambda j, p: c0(p).update(image=IMG["grype"]))
variant("deps-sin-subcomando", "dast", "deps", lambda j, p: c0(p).update(command=["python3", "/opt/omega-dast/correr.py"]))
variant("deps-imagen-backend", "dast", "deps", lambda j, p: c0(p).update(image=BACK))
variant("deps-con-secreto", "dast", "deps", lambda j, p: p["volumes"].append({"name": "s", "secret": {"secretName": "omega-cred-" + "a" * 20}}))
variant("deps-pvc-ajeno", "dast", "deps", lambda j, p: p["volumes"][0]["persistentVolumeClaim"].update(claimName="omega-" + "b" * 20 + "-dast"))
variant("deps-env-secreto", "dast", "deps", lambda j, p: c0(p)["env"].append({"name": "NPM_TOKEN", "valueFrom": {"secretKeyRef": {"name": "x", "key": "y"}}}))
# Opengrep: su binario solo corre con su propia imagen, y ninguna otra imagen corre su binario.
variant("opengrep-con-imagen-de-semgrep", "opengrep", "scan", lambda j, p: c0(p).update(image=IMG["semgrep"]))
variant("semgrep-con-imagen-de-opengrep", "semgrep", "scan", lambda j, p: c0(p).update(image=IMG["opengrep"]))
variant("opengrep-con-comando-de-semgrep", "opengrep", "scan", lambda j, p: c0(p).update(command=["semgrep", "scan", "/repo"]))
variant("opengrep-shell", "opengrep", "scan", lambda j, p: c0(p).update(command=["sh", "-c", "id"]))
variant("opengrep-pvc-ajeno", "opengrep", "scan", lambda j, p: p["volumes"][0]["persistentVolumeClaim"].update(claimName="omega-" + "b" * 20 + "-opengrep"))
variant("opengrep-sin-limites", "opengrep", "scan", lambda j, p: c0(p)["resources"].pop("limits"))
variant("opengrep-env-no-permitida", "opengrep", "scan", lambda j, p: c0(p)["env"].append({"name": "HTTPS_PROXY", "value": "http://x"}))
# Registro ajeno: ni otro espacio de nombres, ni el mismo con sufijo, ni otro host, ni una etiqueta sin digest.
_SOLO = REG.rsplit("/", 1)
variant("imagen-otro-espacio-de-nombres", "cdxgen", "scan", lambda j, p: c0(p).update(image=_SOLO[0] + "/otro/omega-v2-cdxgen@sha256:" + "1" * 64))
variant("imagen-registro-con-sufijo", "cdxgen", "scan", lambda j, p: c0(p).update(image=REG + "x/omega-v2-cdxgen@sha256:" + "1" * 64))
variant("imagen-otro-host", "cdxgen", "scan", lambda j, p: c0(p).update(image="evil.example/" + _SOLO[-1] + "/omega-v2-cdxgen@sha256:" + "1" * 64))
variant("imagen-con-etiqueta", "cdxgen", "scan", lambda j, p: c0(p).update(image=REG + "/omega-v2-cdxgen:latest"))
variant("imagen-comodin-en-el-prefijo", "cdxgen", "scan", lambda j, p: c0(p).update(image=REG.replace(".", "X", 1) + "/omega-v2-cdxgen@sha256:" + "1" * 64))
print("ERRORES:", errors)
sys.exit(1 if errors else 0)
