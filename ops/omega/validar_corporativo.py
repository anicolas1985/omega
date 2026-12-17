"""Comprueba la salida de kubectl kustomize sin conectarse al clúster."""
import argparse
import ipaddress
import re
import sys
from pathlib import Path

import yaml


def exigir(ok, mensaje):
    if not ok:
        raise SystemExit(mensaje)


def validar(recursos, plantilla, application):
    def recurso(tipo, nombre):
        for obj in recursos:
            if obj["kind"] == tipo and obj["metadata"]["name"] == nombre:
                return obj["spec"]
        raise SystemExit(f"Falta {tipo}/{nombre}")

    def contenedor(nombre):
        return recurso("Deployment", "omega-v2-" + nombre)["template"]["spec"]["containers"][0]

    core, worker = contenedor("core"), contenedor("worker")
    entorno = core["envFrom"][0]["configMapRef"]["name"]
    exigir(entorno == worker["envFrom"][0]["configMapRef"]["name"], "Entornos distintos")
    cfg = next(d["data"] for d in recursos if d["kind"] == "ConfigMap" and d["metadata"]["name"] == entorno)
    exigir(cfg["OMEGA_PROFILE"] == "production", "Falta perfil de producción")
    proxies = [p.strip() for p in cfg.get("OMEGA_PROXIES_CONFIABLES", "").split(",") if p.strip()]
    exigir(proxies, "Falta OMEGA_PROXIES_CONFIABLES (red del controlador de Ingress)")
    try:
        redes = [ipaddress.ip_network(p, strict=False) for p in proxies]
    except ValueError:
        raise SystemExit("OMEGA_PROXIES_CONFIABLES debe ser una lista de IP o redes CIDR separadas por comas")
    imagen = core["image"]
    # El registro del ConfigMap (OMEGA_REGISTRY) es el que reciben Core y Worker y el que fija la política.
    registro = cfg.get("OMEGA_REGISTRY", "")
    exigir(registro, "Falta OMEGA_REGISTRY en el ConfigMap omega-entorno")
    exigir(re.fullmatch(re.escape(registro) + r"/omega-v2-backend@sha256:[a-f0-9]{64}", imagen),
           "Imagen incompatible con OMEGA_REGISTRY y con la política de admisión")
    env = {e["name"]: e.get("value") for e in worker["env"]}
    for rol, contenedor_rol in (("Core", core), ("Worker", worker)):
        propio = {e["name"]: e.get("value") for e in contenedor_rol["env"]}.get("OMEGA_REGISTRY", registro)
        exigir(propio == registro, f"OMEGA_REGISTRY del {rol} difiere del ConfigMap omega-entorno")
    for obj in recursos:
        if obj["kind"] == "ValidatingAdmissionPolicy":
            fijado = {v["name"]: v["expression"] for v in obj["spec"]["variables"]}.get("registry")
            exigir(fijado == f"'{registro}'", "La política de admisión fija otro registro que OMEGA_REGISTRY")
    exigir(imagen == worker["image"] == env["OMEGA_IMAGE"], "El Worker y el Core difieren")
    for nombre in ("omega-v2-inputs", "omega-v2-state"):
        clase = recurso("PersistentVolumeClaim", nombre)["storageClassName"]
        exigir(clase == cfg["OMEGA_STORAGE_CLASS"] and clase != "local-path", "Revisar StorageClass")
    dns, https = recurso("CiliumNetworkPolicy", "omega-v2-core-inteligencia")["egress"]
    for destinos in (dns["toPorts"][0]["rules"]["dns"], https["toFQDNs"]):
        exigir({"matchName": cfg["OMEGA_GITLAB_HOST"]} in destinos, "Falta GitLab en Cilium")
        exigir({"matchName": "login.microsoftonline.com"} in destinos, "Falta Entra en Cilium")
    ingreso = recurso("Ingress", "omega")
    regla, = ingreso["rules"]
    exigir(regla["host"] == cfg["OMEGA_PUBLIC_HOST"] and ingreso["tls"][0]["hosts"] == [regla["host"]],
           "El dominio público y el Ingress difieren")
    rutas = {(p["path"], p["pathType"]) for p in regla["http"]["paths"]}
    exigir(rutas == {("/", "Exact"), ("/api", "Prefix"), ("/v3", "Prefix")}, "Revisar rutas públicas")
    recurso("NetworkPolicy", "omega-desde-ingress")
    if not plantilla:
        exigir(not imagen.endswith("0" * 64), "Falta el digest aprobado del backend")
        for clave in ("OMEGA_GITLAB_HOST", "OMEGA_PUBLIC_HOST"):
            exigir(not cfg[clave].endswith(".example"), f"Reemplazá {clave}")
        ejemplo = ipaddress.ip_network("192.0.2.0/24")
        exigir(not any(r.version == 4 and r.overlaps(ejemplo) for r in redes), "Reemplazá OMEGA_PROXIES_CONFIABLES")
        app = yaml.safe_load(application.read_text())["spec"]
        exigir(app["source"]["path"] == "infra/overlays/corporativo", "Ruta GitOps incorrecta")
        exigir(".example/" not in app["source"]["repoURL"], "Falta el repositorio GitOps")
        exigir(re.fullmatch("[a-f0-9]{40}", app["source"]["targetRevision"]), "Falta el SHA de GitOps")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plantilla", action="store_true", help="Permitir ejemplos sin completar")
    parser.add_argument("--application", type=Path, default=Path(__file__).with_name("argocd-corporativo.yaml"),
                        help="Application de Argo CD que se usará en el destino")
    args = parser.parse_args()
    validar(list(yaml.safe_load_all(sys.stdin)), args.plantilla, args.application)
    print("Plantilla válida, pendiente de personalizar" if args.plantilla else "Validación estática OK")
