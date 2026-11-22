"""Runner Kubernetes de OMEGA v2: PoC de cdxgen, Semgrep y Trivy SCA.

El proceso debe correr en un worker separado del servidor HTTP, con ServiceAccount
limitado a Jobs/Pods en omega-poc. Las tareas no reciben credenciales Kubernetes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Mapping

from .planificador_v2 import Resultado, Tarea

SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
MOTORES = {
    "cdxgen": ("cdxgen", "sbom", "sbom.cdx.json"),
    "semgrep": ("semgrep", "semgrep-sarif", "semgrep.sarif"),
    "trivy-sca": ("trivy", "trivy-sca-json", "trivy-sca.json"),
}
MOTORES_REPO = {
    "cdxgen": "ghcr.io/anicolas1985/omega-v2-cdxgen",
    "semgrep": "ghcr.io/anicolas1985/omega-v2-semgrep",
    "trivy": "ghcr.io/anicolas1985/omega-v2-trivy",
}
PREFIJO = "/apis/batch/v1/namespaces/"
SVC = Path("/var/run/secrets/kubernetes.io/serviceaccount")


def utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def valido(nombre: str) -> str:
    if not isinstance(nombre, str) or not SLUG.fullmatch(nombre):
        raise ValueError("identificador inválido: solo [a-z0-9-], máximo 40")
    return nombre


def leer_manifest(path: Path) -> dict[str, str]:
    """No permite tags mutables; solo imágenes permitidas por SHA-256."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or set(raw) != set(MOTORES_REPO):
        raise ValueError("release de motores incompleto o con motores desconocidos")
    for motor, imagen in raw.items():
        prefijo = MOTORES_REPO[motor] + "@"
        if not isinstance(imagen, str) or not imagen.startswith(prefijo) or not DIGEST.fullmatch(imagen[len(prefijo):]):
            raise ValueError("imagen sin digest válido o fuera de la lista permitida")
    return raw


def validar_salida(tarea_id: str, ruta: Path) -> str:
    """No confundir JSON parseable con cobertura o findings válidos."""
    if tarea_id not in MOTORES:
        raise ValueError("motor no autorizado")
    if ruta.is_symlink() or not ruta.is_file() or ruta.stat().st_size > 100 * 1024 * 1024:
        raise ValueError("archivo ausente, simbólico o demasiado grande")
    with ruta.open("rb") as entrada:
        datos = json.load(entrada)
    if not isinstance(datos, dict):
        raise ValueError("la salida no es un objeto")
    if tarea_id == "cdxgen" and (datos.get("bomFormat") != "CycloneDX" or
                                not isinstance(datos.get("components", []), list)):
        raise ValueError("SBOM CycloneDX inválido")
    if tarea_id == "semgrep" and (datos.get("version") != "2.1.0" or
                                not isinstance(datos.get("runs"), list)):
        raise ValueError("SARIF inválido")
    if tarea_id == "trivy-sca" and (not isinstance(datos.get("SchemaVersion"), int) or
                                   not isinstance(datos.get("Results", []), list)):
        raise ValueError("salida Trivy inválida")
    return hashlib.sha256(ruta.read_bytes()).hexdigest()


class KubeAPI:
    """Cliente HTTP autenticado contra API Kubernetes, sin dependencias Python externas."""
    def __init__(self, serviceaccount: Path = SVC):
        if not (serviceaccount / "token").is_file():
            raise RuntimeError("falta token de ServiceAccount")
        self.token = (serviceaccount / "token").read_text().strip()
        self.context = ssl.create_default_context(cafile=str(serviceaccount / "ca.crt"))
        host = os.environ.get("KUBERNETES_SERVICE_HOST", "")
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        if not host or not port.isdigit():
            raise RuntimeError("no se encontró Kubernetes in-cluster API")
        self.server = "https://" + host + ":" + port

    def call(self, method: str, endpoint: str, payload: dict | None = None) -> dict:
        if method not in {"GET", "POST", "DELETE"} or not endpoint.startswith("/") or ".." in endpoint:
            raise ValueError("petición Kubernetes no permitida")
        request = urllib.request.Request(
            self.server + endpoint, method=method,
            data=(json.dumps(payload).encode() if payload is not None else None),
            headers={"Authorization": "Bearer " + self.token,
                     "Content-Type": "application/json", "Accept": "application/json"},
        )
        with urllib.request.urlopen(request, context=self.context, timeout=15) as resp:
            return json.loads(resp.read(1024 * 1024))

    def get_job(self, namespace: str, name: str) -> dict:
        return self.call("GET", PREFIJO + namespace + "/jobs/" + name)

    def create_job(self, namespace: str, manifest: dict) -> dict:
        return self.call("POST", PREFIJO + namespace + "/jobs", manifest)

    def delete_job(self, namespace: str, name: str) -> dict:
        return self.call("DELETE", PREFIJO + namespace + "/jobs/" + name,
                         {"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background"})

    def pods(self, namespace: str, job: str) -> list[dict]:
        selector = urllib.parse.quote("job-name=" + job, safe="")
        data = self.call("GET", "/api/v1/namespaces/" + namespace + "/pods?labelSelector=" + selector)
        return data.get("items", [])

    def pod_log(self, namespace: str, pod: str) -> str:
        # La respuesta /log es texto, no JSON.
        url = self.server + "/api/v1/namespaces/" + namespace + "/pods/" + pod + "/log?tailLines=500"
        req = urllib.request.Request(url, headers={"Authorization": "Bearer " + self.token})
        with urllib.request.urlopen(req, context=self.context, timeout=15) as resp:
            return resp.read(256 * 1024).decode("utf-8", errors="replace")


def job_spec(tarea: Tarea, imagen: str, evaluacion: str, repo: str,
             namespace: str = "omega-poc", pvc: str = "omega-datos") -> dict:
    """Solo argumentos propios definidos en código; nunca comandos enviados por el usuario."""
    valido(evaluacion)
    valido(repo)
    if tarea.id not in MOTORES or tarea.motor != MOTORES[tarea.id][0]:
        raise ValueError("tarea no autorizada")
    base = MOTORES_REPO[tarea.motor] + "@"
    if not imagen.startswith(base) or not DIGEST.fullmatch(imagen[len(base):]):
        raise ValueError("imagen no autorizada o sin digest")
    nombre = "omega-" + evaluacion[:24] + "-" + tarea.id
    salida = "/salida/" + MOTORES[tarea.id][2]
    if tarea.id == "cdxgen":
        comando = ["cdxgen", "-r", "--no-install-deps", "-o", salida, "/repo"]
    elif tarea.id == "semgrep":
        comando = ["semgrep", "scan", "--config", "/reglas/omega.yml",
                   "--sarif", "--output", salida, "--metrics", "off",
                   "--disable-version-check", "--quiet", "/repo"]
    else:
        comando = ["trivy", "sbom", "--format", "json", "--output", salida, "--quiet",
                   "--skip-db-update", "--skip-java-db-update", "--offline-scan",
                   "/entradas/sbom.cdx.json"]
    mounts = [
        {"name": "datos", "mountPath": "/repo", "subPath": "repos/" + repo, "readOnly": True},
        {"name": "datos", "mountPath": "/salida", "subPath": "evaluaciones/" + evaluacion + "/" + tarea.id},
        {"name": "temporal", "mountPath": "/tmp"},
    ]
    if tarea.id == "trivy-sca":
        mounts.append({"name": "datos", "mountPath": "/entradas",
                       "subPath": "evaluaciones/" + evaluacion + "/cdxgen", "readOnly": True})
        mounts.append({"name": "datos", "mountPath": "/bases/trivy",
                       "subPath": "bases/trivy", "readOnly": True})
    return {
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"namespace": namespace, "name": nombre,
                     "labels": {"app.kubernetes.io/part-of": "omega-v2",
                                "omega-evaluacion": evaluacion, "omega-tarea": tarea.id}},
        "spec": {
            "parallelism": 1, "completions": 1, "backoffLimit": 0,
            "activeDeadlineSeconds": 1900, "ttlSecondsAfterFinished": 3600,
            "template": {
                "metadata": {"labels": {"app.kubernetes.io/part-of": "omega-v2"}},
                "spec": {
                    "restartPolicy": "Never",
                    "automountServiceAccountToken": False,
                    "imagePullSecrets": [{"name": "omega-ghcr"}],
                    "securityContext": {"runAsUser": 10001, "runAsGroup": 10001,
                                        "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "motor", "image": imagen, "imagePullPolicy": "IfNotPresent",
                        "command": comando,
                        "env": [{"name": "HOME", "value": "/tmp"},
                                {"name": "TMPDIR", "value": "/tmp"},
                                {"name": "SEMGREP_SEND_METRICS", "value": "off"},
                                {"name": "TRIVY_CACHE_DIR", "value": "/bases/trivy"}],
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                            "capabilities": {"drop": ["ALL"]}},
                        "resources": {
                            "requests": {"cpu": "250m", "memory": "512Mi", "ephemeral-storage": "256Mi"},
                            "limits": {"cpu": "2", "memory": "3Gi", "ephemeral-storage": "1Gi"},
                        },
                        "volumeMounts": mounts,
                    }],
                    "volumes": [{"name": "datos", "persistentVolumeClaim": {"claimName": pvc}},
                                {"name": "temporal", "emptyDir": {"sizeLimit": "1Gi"}}],
                },
            },
        },
    }


class RunnerKubernetes:
    def __init__(self, api, datos: Path, imagenes: Mapping[str, str], namespace: str = "omega-poc",
                 timeout: int = 1800, free_min: int = 8 * 1024**3):
        self.api = api
        self.datos = datos
        self.imagenes = dict(imagenes)
        self.namespace = valido(namespace)
        self.timeout = timeout
        self.free_min = free_min
        if self.imagenes != leer_manifest_dict(self.imagenes):
            raise ValueError("release de motores inconsistente")

    def _detener_job(self, nombre: str) -> bool:
        """Cancelar el Job identificado y verificar que sus Pods fueron retirados.

        Kubernetes DELETE aceptado no equivale a cancelación confirmada.
        Si el API falla o la terminación no se verifica, informar fallo.
        """
        try:
            self.api.delete_job(self.namespace, nombre)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                return False
        except (urllib.error.URLError, TimeoutError, OSError, KeyError):
            return False
        limite = time.monotonic() + 30
        while time.monotonic() < limite:
            try:
                pods = self.api.pods(self.namespace, nombre)
                try:
                    self.api.get_job(self.namespace, nombre)
                    existe = True
                except urllib.error.HTTPError as error:
                    if error.code != 404:
                        return False
                    existe = False
                if not pods and not existe:
                    return True
            except (urllib.error.URLError, TimeoutError, OSError, KeyError):
                return False
            time.sleep(1)
        return False

    def ejecutar(self, tarea: Tarea, insumos: Mapping[str, str], *, evaluacion: str, repo: str,
                cancelado: Callable[[], bool] | None = None) -> Resultado:
        if tarea.id not in MOTORES:
            return Resultado("blocked", motivo="motor no habilitado en Kubernetes PoC")
        valido(evaluacion)
        valido(repo)
        if cancelado is not None and cancelado():
            return Resultado("cancelled", motivo="cancelación solicitada antes de crear Job")
        repo_path = self.datos / "repos" / repo
        salida = self.datos / "evaluaciones" / evaluacion / tarea.id
        if not repo_path.is_dir() or repo_path.is_symlink():
            return Resultado("blocked", motivo="repositorio ausente")
        if shutil.disk_usage(self.datos).free < self.free_min:
            return Resultado("blocked", motivo="espacio libre inferior al mínimo operacional")
        salida.mkdir(parents=True, exist_ok=True, mode=0o700)
        if tarea.id == "trivy-sca":
            origen = self.datos / "evaluaciones" / evaluacion / "cdxgen" / "sbom.cdx.json"
            try:
                validar_salida("cdxgen", origen)
                if insumos.get("sbom") != str(origen):
                    return Resultado("blocked", motivo="referencia de SBOM no coincide con el DAG")
                if not (self.datos / "bases" / "trivy" / "db").is_dir():
                    return Resultado("blocked", motivo="base Trivy offline no disponible")
            except (OSError, ValueError, json.JSONDecodeError):
                return Resultado("blocked", motivo="SBOM no válido")
        imagen = self.imagenes[tarea.motor]
        manifest = job_spec(tarea, imagen, evaluacion, repo, namespace=self.namespace)
        nombre = manifest["metadata"]["name"]
        try:
            self.api.create_job(self.namespace, manifest)
            limite = time.monotonic() + self.timeout
            estado = "timeout"
            motivo = "Job Kubernetes fallido o excedió el plazo"
            while time.monotonic() < limite:
                if cancelado is not None and cancelado():
                    confirmado = self._detener_job(nombre)
                    estado = "cancelled" if confirmado else "failed"
                    motivo = ("Job eliminado y cancelación confirmada" if confirmado
                              else "cancelación solicitada, pero no se confirmó el retiro del Job")
                    break
                respuesta = self.api.get_job(self.namespace, nombre)
                status = respuesta.get("status", {})
                if status.get("succeeded", 0):
                    estado = "succeeded"
                    break
                if status.get("failed", 0):
                    estado = "failed"
                    break
                time.sleep(1 if cancelado is not None else 3)
            else:
                # Sin esto, el Job seguía corriendo después del timeout del worker.
                if not self._detener_job(nombre):
                    estado = "failed"
                    motivo = "timeout alcanzado; no se confirmó terminación del Job"
                else:
                    motivo = "Job terminado por timeout y recursos liberados"
            pods = self.api.pods(self.namespace, nombre)
            # Los logs crudos podrían contener datos sensibles: se guarda metadato, no contenido.
            (salida / "estado-job.json").write_text(json.dumps({
                "job": nombre, "motor": tarea.motor, "estado": estado,
                "pods": [p.get("metadata", {}).get("name", "") for p in pods],
                "instante_utc": utc(),
                "logs": "Consultar Kubernetes durante ventana de retención; no se exportan logs crudos",
            }, sort_keys=True, indent=2), encoding="utf-8")
            if estado != "succeeded":
                return Resultado(estado, motivo=motivo)
            clave, nombre_archivo = MOTORES[tarea.id][1:]
            archivo = salida / nombre_archivo
            try:
                sha256 = validar_salida(tarea.id, archivo)
            except (ValueError, OSError, json.JSONDecodeError):
                return Resultado("failed", motivo="motor terminó sin artefacto válido")
            (salida / "evidencia.json").write_text(json.dumps(
                {"evaluacion": evaluacion, "tarea": tarea.id, "imagen": imagen,
                 "sha256": sha256, "fecha_utc": utc(), "archivo": nombre_archivo},
                sort_keys=True, indent=2), encoding="utf-8")
            return Resultado("succeeded", {clave: str(archivo)})
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, KeyError):
            return Resultado("failed", motivo="error de Kubernetes API")
        # TTLAfterFinished elimina Jobs finalizados luego de la ventana diagnóstica.


def leer_manifest_dict(d: Mapping[str, str]) -> dict[str, str]:
    if not isinstance(d, Mapping) or set(d) != set(MOTORES_REPO):
        raise ValueError("faltan imágenes o hay motores ajenos")
    for motor, imagen in d.items():
        base = MOTORES_REPO[motor] + "@"
        if not isinstance(imagen, str) or not imagen.startswith(base) or not DIGEST.fullmatch(imagen[len(base):]):
            raise ValueError("imagen sin digest de SHA-256")
    return dict(d)
