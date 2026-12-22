#!/usr/bin/env python3
"""Invariantes del despliegue de DefectDojo sobre Argo CD.

Uso: validar.py [render.yaml]
Sin argumentos revisa solo los manifiestos del repositorio. Con la salida de `helm template` del chart
(con ops/defectdojo/values.yaml) revisa además lo que el chart realmente produciría.
Necesita PyYAML. Termina con código 1 si alguna invariante falla.
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parents[2]
BASE_EXTERNA = "postgres.defectdojo-db.svc.cluster.local"
fallos: list[str] = []


def exigir(condicion: bool, mensaje: str) -> None:
    if not condicion:
        fallos.append(mensaje)


def documentos(ruta: Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(ruta.read_text()) if isinstance(d, dict)]


def revisar_repositorio() -> None:
    apps = [d for f in sorted((RAIZ / "ops/argocd/apps").glob("defectdojo*.yaml")) for d in documentos(f)]
    aplicaciones = [d for d in apps if d.get("kind") == "Application"]
    exigir({a["metadata"]["name"] for a in aplicaciones} == {"defectdojo", "defectdojo-db"},
           "Se esperan exactamente las apps defectdojo y defectdojo-db")
    for app in aplicaciones:
        nombre = app["metadata"]["name"]
        sync = app["spec"].get("syncPolicy", {})
        exigir("automated" not in sync, f"{nombre}: la primera sincronización debe ser manual")
        exigir(not app["metadata"].get("finalizers"),
               f"{nombre}: sin finalizer; borrar la Application no debe borrar recursos ni datos")
    proyecto = next(d for d in apps if d.get("kind") == "AppProject")
    destinos = {d["namespace"] for d in proyecto["spec"]["destinations"]}
    exigir(destinos == {"defectdojo", "defectdojo-db"}, "El AppProject solo debe llegar a sus dos namespaces")

    sts = next(d for d in documentos(RAIZ / "infra/k8s/defectdojo-db/statefulset.yaml") if d["kind"] == "StatefulSet")
    imagen = sts["spec"]["template"]["spec"]["containers"][0]["image"]
    exigir("@sha256:" in imagen and len(imagen.split("@sha256:")[-1]) == 64, "PostgreSQL requiere digest")
    retencion = sts["spec"].get("persistentVolumeClaimRetentionPolicy", {})
    exigir(retencion == {"whenDeleted": "Retain", "whenScaled": "Retain"}, "El volumen de la base debe retenerse")
    exigir(sts["spec"].get("volumeClaimTemplates"), "El volumen de la base debe salir de volumeClaimTemplates")
    pod = sts["spec"]["template"]["spec"]
    exigir(pod["securityContext"].get("runAsNonRoot") is True, "La base debe correr sin root")
    contenedor = pod["containers"][0]
    exigir(contenedor["securityContext"].get("allowPrivilegeEscalation") is False, "Sin escalada de privilegios")
    exigir(contenedor["securityContext"].get("capabilities", {}).get("drop") == ["ALL"], "Sin capacidades")
    exigir(not any("value" in e and "PASSWORD" in e.get("name", "") for e in contenedor.get("env", [])),
           "La contraseña no puede estar en el manifiesto")

    for ruta in (RAIZ / "infra/k8s/defectdojo-db", RAIZ / "infra/k8s/defectdojo"):
        for archivo in sorted(ruta.glob("*.yaml")):
            exigir(all(d.get("kind") != "Secret" for d in documentos(archivo)),
                   f"{archivo.name}: ningún Secret vive en Git")
        politicas = [d for a in sorted(ruta.glob("network-policy.yaml")) for d in documentos(a)]
        exigir(any(d["metadata"]["name"] == "default-deny" for d in politicas),
               f"{ruta.name}: falta la política default-deny")

    valores = yaml.safe_load((RAIZ / "ops/defectdojo/values.yaml").read_text())
    exigir(valores.get("createSecret") is False and valores.get("createPostgresqlSecret") is False
           and valores.get("createValkeySecret") is False, "El chart no debe generar Secrets")
    exigir(valores["postgresql"]["enabled"] is False, "La base del chart debe estar apagada (base externa)")
    exigir(valores["postgresServer"] == BASE_EXTERNA, "La base externa debe ser " + BASE_EXTERNA)
    exigir(valores["initializer"]["jobAnnotations"].get("argocd.argoproj.io/sync-options") == "Force=true,Replace=true",
           "El Job inicializador debe recrearse con Force=true,Replace=true")
    guion = (RAIZ / "ops/defectdojo/bootstrap.sh").read_text()
    exigir("print(secrets.token_urlsafe" not in guion, "Las contraseñas no pueden llevar salto de línea final")
    exigir(valores["django"]["ingress"]["enabled"] is False, "Sin Ingress: acceso solo dentro del clúster")
    exigir(valores["django"]["nginx"]["tls"]["enabled"] is True, "OMEGA exige HTTPS hacia DefectDojo")


def revisar_render(ruta: Path) -> None:
    docs = documentos(ruta)
    tipos = [d["kind"] for d in docs]
    exigir("Secret" not in tipos, "El chart no debe renderizar Secrets")
    django = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "defectdojo-django")
    volumenes = {v["name"]: v for v in django["spec"]["template"]["spec"]["volumes"]}
    pvc = volumenes["media"].get("persistentVolumeClaim", {}).get("claimName")
    exigir(any(d["kind"] == "PersistentVolumeClaim" and d["metadata"]["name"] == pvc for d in docs),
           "Falta el volumen persistente de adjuntos")
    exigir(volumenes["dojo-tls"]["secret"]["secretName"] == "defectdojo-tls", "Falta certificado de nginx")
    exigir("Ingress" not in tipos, "El chart no debe renderizar un Ingress")
    exigir("StatefulSet" not in [d["kind"] for d in docs if "postgresql" in d["metadata"]["name"]],
           "El chart no debe levantar su propio PostgreSQL")
    for d in docs:
        anotaciones = d["metadata"].get("annotations") or {}
        # Los hooks "test" son pruebas de `helm test`: Argo CD no los ejecuta. Cualquier otro hook sí.
        hook = anotaciones.get("helm.sh/hook", "")
        exigir(not hook or set(hook.replace(" ", "").split(",")) <= {"test", "test-success", "test-failure"},
               f"{d['kind']}/{d['metadata']['name']}: sin hooks de Helm de instalación (Argo CD)")
    servicio = [d for d in docs if d["kind"] == "Service" and d["metadata"]["name"] == "defectdojo-django"]
    exigir(len(servicio) == 1 and servicio[0]["spec"]["ports"][0]["port"] == 443,
           "Falta el Service defectdojo-django en el puerto 443")
    config = [d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "defectdojo"]
    exigir(len(config) == 1 and config[0]["data"].get("DD_DATABASE_HOST", "").strip('"') == BASE_EXTERNA,
           "DD_DATABASE_HOST debe apuntar a la base externa")
    trabajos = [d["metadata"]["name"] for d in docs if d["kind"] == "Job"]
    exigir(trabajos == ["defectdojo-initializer"], f"Job inicializador inesperado: {trabajos}")
    for d in docs:
        # Valkey es un subchart de terceros con su propio contexto de seguridad: se revisa aparte.
        if d["kind"] in {"Deployment", "Job"} and "valkey" not in d["metadata"]["name"]:
            plantilla = d["spec"]["template"]["spec"]
            exigir((plantilla.get("securityContext") or {}).get("runAsNonRoot") is True,
                   f"{d['kind']}/{d['metadata']['name']}: el Pod debe exigir runAsNonRoot")


def revisar_raiz() -> None:
    raiz = documentos(RAIZ / "ops/argocd/root.yaml")
    exigir(len(raiz) == 1 and raiz[0]["kind"] == "Application", "root.yaml debe tener una sola Application")
    spec = raiz[0]["spec"]
    exigir(spec["source"]["path"] == "ops/argocd/apps" and spec["source"].get("directory", {}).get("recurse") is True,
           "La raíz debe vigilar ops/argocd/apps de forma recursiva")
    exigir(spec["syncPolicy"]["automated"] == {"prune": False, "selfHeal": True},
           "La raíz debe tener prune apagado y selfHeal encendido")
    # Entorno de desarrollo (ops/desa): su ApplicationSet y el puerto 8443 de Traefik. Solo estos nombres exactos.
    permitidos = {("ConfigMap", "argocd-cmd-params-cm"), ("Ingress", "argocd"),
                  ("ApplicationSet", "omega-desa"), ("HelmChartConfig", "traefik"),
                  ("Role", "omega-revision-desa"), ("RoleBinding", "omega-revision-desa"),
                  ("Role", "omega-revision-prod"), ("RoleBinding", "omega-revision-prod"),
                  ("ValidatingAdmissionPolicy", "omega-proteger-pvc-desa"),
                  ("ValidatingAdmissionPolicyBinding", "omega-proteger-pvc-desa")}
    for f in sorted((RAIZ / "ops/argocd/apps").glob("*.yaml")):
        for d in documentos(f):
            identidad = (d.get("kind"), d.get("metadata", {}).get("name"))
            if d.get("kind") in {"Application", "AppProject"}:
                exigir(d.get("apiVersion") == "argoproj.io/v1alpha1",
                       f"{f.name}: Application y AppProject deben ser recursos de Argo CD")
            else:
                exigir(identidad in permitidos,
                       f"{f.name}: recurso de bootstrap no permitido: {identidad[0]}/{identidad[1]}")


def main() -> int:
    revisar_repositorio()
    revisar_raiz()
    if len(sys.argv) > 1:
        revisar_render(Path(sys.argv[1]))
    for f in fallos:
        print("FALLO:", f, file=sys.stderr)
    if not fallos:
        print("Invariantes de DefectDojo: OK")
    return 1 if fallos else 0


if __name__ == "__main__":
    sys.exit(main())
