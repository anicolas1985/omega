"""Evalúa la política omega-worker-bases-jobs contra los Jobs reales de omega/bases.py y variantes hostiles.

También comprueba que la política general (omega-worker-jobs) no se aplica a los Jobs de bases y sí al resto.
Requiere cel-python, como tests/politica_admision.py.
"""
import copy, json, sys
import yaml, celpy
from celpy import celtypes

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]
general = next(yaml.safe_load_all(open(ROOT / "infra/k8s/omega-exec/job-admission.yaml")))["spec"]
policy = next(yaml.safe_load_all(open(ROOT / "infra/k8s/omega-exec/bases-admission.yaml")))["spec"]
sys.path.insert(0, str(ROOT))
from omega.bases import jobs

FUNCS = {"substring": lambda s, a, b=None: celtypes.StringType(str(s)[int(a):] if b is None else str(s)[int(a):int(b)]),
         "indexOf": lambda s, x: celtypes.IntType(str(s).find(str(x)))}
env = celpy.Environment()
run = lambda expr, act: env.program(env.compile(expr), functions=FUNCS).evaluate(act)
verdadero = lambda r: (r is True) or (isinstance(r, celtypes.BoolType) and bool(r))


def activacion(job):
    return {"object": celpy.json_to_cel(json.loads(json.dumps(job))),
            "request": celpy.json_to_cel({"userInfo": {"username": "system:serviceaccount:omega-system:omega-worker"}})}


def aplica(spec, job):
    act = activacion(job)
    return all(verdadero(run(c["expression"], act)) for c in spec["matchConditions"])


def evaluate(job):
    act = activacion(job)
    variables = {}
    for v in policy["variables"]:
        variables[celtypes.StringType(v["name"])] = run(v["expression"], {**act, "variables": celtypes.MapType(variables)})
    act["variables"] = celtypes.MapType(variables)
    fallas = []
    for val in policy["validations"]:
        try:
            ok = verdadero(run(val["expression"], act))
        except Exception:
            ok = False
        if not ok:
            fallas.append(val["message"])
    return fallas


REG = next(v["expression"] for v in policy["variables"] if v["name"] == "registry").strip("'")
BACK = REG + "/omega-backend@sha256:" + "c" * 64
from omega.engines import TRIVY_NATIVE_IMAGE as TRIVY
IMG = {"trivy": TRIVY,
       "grype": REG + "/omega-v2-grype@sha256:" + "4" * 64,
       "osv": REG + "/omega-v2-osv@sha256:" + "5" * 64}
PEDIDO, LOTE = "ba-" + "a" * 20, "lote-20261219T200000Z-abcd1234"
errores = 0
for motor in IMG:
    for job in jobs(PEDIDO, motor, LOTE, IMG, BACK, "omega-exec"):
        f = evaluate(job)
        errores += bool(f) + (not aplica(policy, job)) + aplica(general, job)
        print("real", job["metadata"]["name"], "->", "PERMITIDO" if not f else "DENEGADO " + str(f))

base = {m: jobs(PEDIDO, m, LOTE, IMG, BACK, "omega-exec") for m in IMG}


def variante(nombre, motor, paso, mutar):
    global errores
    job = copy.deepcopy(base[motor][paso])
    mutar(job, job["spec"]["template"]["spec"])
    f = evaluate(job) if aplica(policy, job) else (["la general la toma"] if aplica(general, job) else [])
    print("ataque", nombre, "->", "DENEGADO" if f else "PERMITIDO (FALLA)")
    errores += not f


c0 = lambda p: p["containers"][0]
variante("descarga-shell", "trivy", 1, lambda j, p: c0(p).update(command=["sh", "-c", "id"]))
variante("descarga-comando-de-otro-motor", "grype", 1, lambda j, p: c0(p).update(command=["trivy", "image", "--download-db-only", "--cache-dir", "/data", "--no-progress"]))
variante("descarga-imagen-backend", "osv", 1, lambda j, p: c0(p).update(image=BACK))
variante("descarga-imagen-con-etiqueta", "grype", 1, lambda j, p: c0(p).update(image=REG + "/omega-v2-grype:latest"))
variante("descarga-trivy-otra-organizacion", "trivy", 1, lambda j, p: c0(p).update(image="ghcr.io/evil/trivy@sha256:" + TRIVY.split(":")[1]))
variante("descarga-trivy-con-etiqueta", "trivy", 1, lambda j, p: c0(p).update(image="ghcr.io/aquasecurity/trivy:0.76.2"))
variante("descarga-escribe-current", "trivy", 1, lambda j, p: c0(p)["volumeMounts"][0].update(subPath="current/trivy"))
variante("descarga-otro-motor", "grype", 1, lambda j, p: c0(p)["volumeMounts"][0].update(subPath=f"nuevo/{PEDIDO}/trivy"))
variante("descarga-volumen-entero", "osv", 1, lambda j, p: c0(p)["volumeMounts"][0].pop("subPath"))
variante("descarga-subpathexpr", "osv", 1, lambda j, p: c0(p)["volumeMounts"][0].update(subPathExpr="$(X)"))
variante("descarga-env-proxy", "trivy", 1, lambda j, p: c0(p)["env"].append({"name": "HTTPS_PROXY", "value": "http://x"}))
variante("descarga-env-secreto", "grype", 1, lambda j, p: c0(p)["env"].append({"name": "HOME", "valueFrom": {"secretKeyRef": {"name": "x", "key": "y"}}}))
variante("descarga-secreto", "trivy", 1, lambda j, p: p["volumes"].append({"name": "s", "secret": {"secretName": "omega-auth"}}))
variante("descarga-hostpath", "trivy", 1, lambda j, p: p["volumes"].append({"name": "bases", "hostPath": {"path": "/"}}))
variante("descarga-otro-pvc", "trivy", 1, lambda j, p: p["volumes"][0]["persistentVolumeClaim"].update(claimName="omega-state"))
variante("descarga-serviceaccount", "trivy", 1, lambda j, p: p.update(serviceAccountName="omega-worker"))
variante("descarga-hostnetwork", "trivy", 1, lambda j, p: p.update(hostNetwork=True))
variante("descarga-segundo-contenedor", "trivy", 1, lambda j, p: p["containers"].append(dict(c0(p), name="x")))
variante("descarga-pedido-ajeno", "trivy", 1, lambda j, p: j["metadata"]["labels"].update({"omega-bases": "ba-" + "b" * 20}))
variante("descarga-sin-pedido", "trivy", 1, lambda j, p: j["metadata"]["labels"].pop("omega-bases"))
variante("descarga-rol-scanner", "trivy", 1, lambda j, p: [j["metadata"]["labels"].update({"omega-role": "scanner"}), j["spec"]["template"]["metadata"]["labels"].update({"omega-role": "scanner"})])
variante("descarga-nombre-activar", "trivy", 1, lambda j, p: j["metadata"].update(name=j["metadata"]["name"].replace("bajar1", "activar")))
variante("activar-con-red", "trivy", -1, lambda j, p: [j["metadata"]["labels"].update({"omega-role": "bases-red"}), j["spec"]["template"]["metadata"]["labels"].update({"omega-role": "bases-red"})])
variante("activar-comando-arbitrario", "grype", -1, lambda j, p: c0(p).update(command=["python3", "-c", "import os"]))
variante("activar-otro-pedido", "grype", -1, lambda j, p: c0(p)["command"].__setitem__(4, "ba-" + "b" * 20))
variante("activar-lote-con-ruta", "osv", -1, lambda j, p: c0(p)["command"].__setitem__(6, "../etc"))
variante("activar-imagen-motor", "osv", -1, lambda j, p: c0(p).update(image=IMG["osv"]))
variante("preparar-como-activar", "osv", 0, lambda j, p: c0(p)["command"].__setitem__(3, "activar"))
print("ERRORES:", errores)
sys.exit(1 if errores else 0)
