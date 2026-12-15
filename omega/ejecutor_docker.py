"""Ejecutor de motores sobre un Docker local, con la misma interfaz que `kube.Kubernetes`.

El Worker sigue armando Jobs, PVC y Secrets con `kube.job_spec`, `volume_spec` y `secret_spec`; esta
clase los traduce:

- PVC → subcarpeta `<OMEGA_DOCKER_EXEC_DIR>/<nombre>` del volumen compartido `OMEGA_DOCKER_VOLUMEN`.
  El Worker la crea con su propio usuario (10001), así los motores pueden escribir sin chown ni root.
- Secret → subcarpeta `<nombre>` con el archivo `token` (0400). Solo la montan prepare y collect.
- Job → contenedor con el mismo nombre y etiquetas. Cada montaje del Pod pasa a un montaje del volumen
  compartido por subruta (Docker Engine 26 o posterior), así el motor solo ve su repo y su salida.

Aislamiento equivalente al de omega-exec: usuario 10001, sin capacidades, raíz de solo lectura,
no-new-privileges, /tmp en tmpfs de 512 MiB, límites de memoria, CPU y procesos. El scan corre sin red;
prepare y collect solo en la red interna OMEGA_DOCKER_RED, que no tiene salida y llega al Core.
`validar()` revisa cada contenedor antes de crearlo, en el papel de la ValidatingAdmissionPolicy.
El Worker habla con Docker a través de un proxy del socket que solo expone contenedores (ver
docker-compose.yml); el Core nunca tiene acceso a Docker.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import shutil
import socket
import sys
import time
import urllib.parse
from pathlib import Path

from . import config
from .kube import API, PVC, SECRET, explicar

VERSION_API = "1.45"  # Docker Engine 26: primera versión con subrutas de volumen.
USUARIO = "10001:10001"
ETIQUETA = "app.kubernetes.io/part-of"
WORKSPACE = re.compile(r"omega-([a-f0-9]{20})-([a-z0-9-]{1,40})")
CREDENCIAL = re.compile(r"omega-cred-([a-f0-9]{20})")
CONTENEDOR = re.compile(r"omega-[a-f0-9]{20}-[a-z0-9-]{1,40}-(prepare|deps|scan|collect)")
TMPFS = "rw,nosuid,nodev,size=512m,mode=1777"


class DockerError(RuntimeError):
    def __init__(self, status: int, mensaje: str):
        super().__init__(f"Docker respondió HTTP {status}: {mensaje[:200]}")
        self.status = status


class ImagenAusente(DockerError):
    """La imagen del motor no está en el Docker local: el instalador debe descargarla antes."""


class ContenedorRechazado(ValueError):
    """El contenedor no cumple la política de aislamiento de OMEGA."""


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def _conexion(host: str, timeout: float) -> http.client.HTTPConnection:
    if host.startswith("unix://"):
        return _UnixConnection(host[len("unix://"):], timeout)
    parts = urllib.parse.urlsplit(host)
    return http.client.HTTPConnection(parts.hostname, parts.port or 2375, timeout=timeout)


def _demux(raw: bytes) -> bytes:
    """Une stdout y stderr del formato multiplexado de Docker (contenedores sin TTY)."""
    out, i = bytearray(), 0
    while i + 8 <= len(raw) and raw[i] in (0, 1, 2) and raw[i + 1:i + 4] == b"\0\0\0":
        size = int.from_bytes(raw[i + 4:i + 8], "big")
        out += raw[i + 8:i + 8 + size]
        i += 8 + size
    return bytes(out) if i else raw


def _borrar_arbol(path: Path) -> None:
    """Borra un espacio de trabajo; prepare deja el repo en 0550/0440 y hay que devolver permisos."""
    if not path.exists():
        return
    for raiz, dirs, _ in os.walk(path):
        for nombre in dirs:
            sub = Path(raiz) / nombre
            if not sub.is_symlink():
                sub.chmod(0o700)
    path.chmod(0o700)
    shutil.rmtree(path)


class Docker:
    """Cliente mínimo de la API de Docker para los motores de OMEGA."""

    pausa = 3

    def __init__(self, host: str | None = None, raiz: Path | None = None, imagenes=None):
        self.host = host or config.DOCKER_HOST
        self.raiz = Path(raiz or config.DOCKER_EXEC_DIR)
        if imagenes is None:
            from .engines import CHECKOV_NATIVE_IMAGE, enabled_images
            imagenes = {*enabled_images().values(), CHECKOV_NATIVE_IMAGE, config.IMAGE}
        self.imagenes = {i for i in imagenes if i}

    # API HTTP -------------------------------------------------------------------------------------

    def _llamar(self, metodo: str, ruta: str, cuerpo: dict | None = None, *, limite: int = 2 * 1024 * 1024,
                timeout: float = 30) -> tuple[int, bytes]:
        conn = _conexion(self.host, timeout)
        try:
            datos = json.dumps(cuerpo).encode() if cuerpo is not None else None
            headers = {"Content-Type": "application/json"} if datos is not None else {}
            # /version va sin prefijo: un Docker anterior a la API pedida rechazaría la ruta sin decir su versión.
            conn.request(metodo, ruta if ruta == "/version" else "/v" + VERSION_API + ruta, body=datos, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.read(limite)
        finally:
            conn.close()

    def _json(self, metodo: str, ruta: str, cuerpo: dict | None = None, permitidos=(200, 201, 204)):
        status, raw = self._llamar(metodo, ruta, cuerpo)
        if status not in permitidos:
            try:
                mensaje = json.loads(raw).get("message", "")
            except ValueError:
                mensaje = raw.decode("utf-8", "replace")
            if status == 404 and "image" in mensaje.lower():
                raise ImagenAusente(status, mensaje)
            raise DockerError(status, mensaje)
        return status, (json.loads(raw) if raw.strip() else {})

    def comprobar(self) -> str:
        """Verifica que el Docker sea accesible y soporte subrutas de volumen. Devuelve la versión."""
        _, version = self._json("GET", "/version")
        api = tuple(int(x) for x in str(version.get("ApiVersion", "0.0")).split(".")[:2])
        if api < tuple(int(x) for x in VERSION_API.split(".")):
            raise RuntimeError("OMEGA necesita Docker Engine 26 o posterior (API " + VERSION_API +
                               "); este Docker ofrece la API " + str(version.get("ApiVersion")))
        return str(version.get("Version", "?"))

    # Interfaz de kube.Kubernetes ------------------------------------------------------------------

    def core_service_url(self) -> str:
        return config.CORE_URL

    def create(self, collection: str, obj: dict) -> dict:
        nombre = obj["metadata"]["name"]
        if collection == PVC:
            if not WORKSPACE.fullmatch(nombre):
                raise ContenedorRechazado("Espacio de trabajo con nombre no permitido")
            (self.raiz / nombre).mkdir(mode=0o700)
            return obj
        if collection == SECRET:
            if not CREDENCIAL.fullmatch(nombre):
                raise ContenedorRechazado("Credencial con nombre no permitido")
            carpeta = self.raiz / nombre
            carpeta.mkdir(mode=0o700)
            archivo = carpeta / "token"
            fd = os.open(archivo, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
            with os.fdopen(fd, "wb") as f:
                f.write(base64.b64decode(obj["data"]["token"]))
            return {"metadata": obj["metadata"]}
        if collection == API:
            cuerpo = self.contenedor(obj)
            self.validar(cuerpo)
            self._json("POST", "/containers/create?name=" + urllib.parse.quote(nombre), cuerpo)
            self._json("POST", "/containers/" + nombre + "/start", permitidos=(204, 304))
            return self.admitido(obj)
        raise ValueError("Colección no soportada en modo docker")

    def delete(self, collection: str, name: str) -> None:
        if collection == API:
            if not CONTENEDOR.fullmatch(name):
                raise ContenedorRechazado("Contenedor ajeno a OMEGA")
            # 404: ya no existe; 409: Docker ya lo está retirando.
            self._json("DELETE", "/containers/" + name + "?force=1", permitidos=(204, 404, 409))
            return
        if collection in (PVC, SECRET):
            patron = WORKSPACE if collection == PVC else CREDENCIAL
            if not patron.fullmatch(name):
                raise ContenedorRechazado("Carpeta ajena a OMEGA")
            _borrar_arbol(self.raiz / name)
            return
        raise ValueError("Colección no soportada en modo docker")

    def list(self, collection: str, selector: str) -> list[dict]:
        if collection == API:
            filtros = urllib.parse.quote(json.dumps({"label": [selector]}))
            _, items = self._json("GET", "/containers/json?all=1&filters=" + filtros)
            return [{"metadata": {"name": (c.get("Names") or ["/"])[0].lstrip("/"),
                                  "labels": c.get("Labels") or {}}} for c in items]
        if collection in (PVC, SECRET):
            resultado = []
            for carpeta in sorted(self.raiz.iterdir()) if self.raiz.is_dir() else []:
                if collection == SECRET and (m := CREDENCIAL.fullmatch(carpeta.name)):
                    rol = "credential"
                elif collection == PVC and not CREDENCIAL.fullmatch(carpeta.name) and (
                        m := WORKSPACE.fullmatch(carpeta.name)):
                    rol = "workspace"
                else:
                    continue
                resultado.append({"metadata": {"name": carpeta.name, "labels": {
                    ETIQUETA: "omega-v2", "omega-evaluation": "ev-" + m[1], "omega-role": rol}}})
            return resultado
        raise ValueError("Colección no soportada en modo docker")

    def _estado(self, name: str) -> dict | None:
        status, raw = self._llamar("GET", "/containers/" + name + "/json")
        if status == 404:
            return None
        if status != 200:
            raise DockerError(status, raw.decode("utf-8", "replace"))
        return json.loads(raw)

    def wait_job(self, name: str, *, timeout: int = 1800, cancelled=lambda: False, tick=lambda: None,
                 before_timeout_delete=lambda: None) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            tick()
            if cancelled():
                self.delete(API, name)
                return "cancelled"
            info = self._estado(name)
            if info is None:
                return "missing"
            estado = info.get("State") or {}
            if estado.get("Status") in ("exited", "dead"):
                ok = estado.get("ExitCode") == 0 and not estado.get("OOMKilled")
                return "succeeded" if ok else "failed"
            time.sleep(self.pausa)
        before_timeout_delete()
        self.delete(API, name)
        return "timed_out"

    def wait_deleted(self, name: str, timeout: int = 60) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._estado(name) is None:
                return
            time.sleep(min(self.pausa, 2))
        raise RuntimeError("El contenedor no confirmó su eliminación: " + name)

    def exit_code(self, name: str) -> int | None:
        try:
            estado = (self._estado(name) or {}).get("State") or {}
        except Exception:
            return None
        code = estado.get("ExitCode")
        return code if estado.get("Status") in ("exited", "dead") and isinstance(code, int) else None

    def job_diagnostic(self, name: str) -> str:
        try:
            info = self._estado(name)
        except Exception:
            return explicar(["container_status_unavailable"])
        if info is None:
            return explicar(["container:missing"])
        estado = info.get("State") or {}
        etapa = str(((info.get("Config") or {}).get("Labels") or {}).get("omega-stage", "container"))[:32]
        if estado.get("OOMKilled"):
            motivo = "OOMKilled"
        elif estado.get("Status") in ("exited", "dead"):
            motivo = "Error" if estado.get("ExitCode") else "Completed"
        else:
            motivo = str(estado.get("Status", "unknown"))[:40]
        notas = [etapa + ":" + motivo + ":exit" + str(estado.get("ExitCode", "?"))]
        if estado.get("Error"):
            notas.append("docker:" + str(estado["Error"])[:80])
        return explicar(notas)

    def log_tail(self, name: str) -> str:
        from .registro_motor import LINEAS, limpiar
        try:
            status, raw = self._llamar("GET", "/containers/" + name + "/logs?stdout=1&stderr=1&tail=" +
                                       str(LINEAS * 2), limite=65536)
            if status != 200:
                return ""
            return limpiar(_demux(raw)[-16384:].decode("utf-8", "replace"))
        except Exception:
            return ""

    # Traducción y política ------------------------------------------------------------------------

    def _subruta(self, relativa: str) -> str:
        destino = (self.raiz / relativa).resolve()
        if self.raiz.resolve() not in destino.parents:
            raise ContenedorRechazado("Subruta fuera del volumen de ejecución")
        # Docker exige que la subruta exista; prepare ya creó repo y out antes del scan.
        destino.mkdir(mode=0o700, parents=True, exist_ok=True)
        return relativa

    def contenedor(self, job: dict) -> dict:
        """Cuerpo de POST /containers/create equivalente al Job de `kube.job_spec`."""
        pod = job["spec"]["template"]["spec"]
        c = pod["containers"][0]
        etapa = c["name"]
        if etapa == "deps":
            raise ContenedorRechazado("La etapa deps (DAST) necesita salida filtrada a registros y no corre en Docker")
        volumenes = {v["name"]: v for v in pod["volumes"]}
        montajes = []
        for m in c["volumeMounts"]:
            vol = volumenes[m["name"]]
            if "persistentVolumeClaim" in vol:
                relativa = vol["persistentVolumeClaim"]["claimName"] + ("/" + m["subPath"] if m.get("subPath") else "")
            elif "secret" in vol:
                relativa = vol["secret"]["secretName"]
            else:
                continue  # emptyDir de /tmp: pasa a tmpfs
            montajes.append({"Type": "volume", "Source": config.DOCKER_VOLUMEN, "Target": m["mountPath"],
                             "ReadOnly": bool(m.get("readOnly")),
                             "VolumeOptions": {"NoCopy": True, "Subpath": self._subruta(relativa)}})
        etiquetas = {**job["metadata"]["labels"], "omega-stage": etapa}
        memoria = config.DOCKER_MEMORIA_MIB * 1024 * 1024
        return {
            "Image": c["image"], "Entrypoint": list(c["command"]), "User": USUARIO,
            "Env": [e["name"] + "=" + e["value"] for e in c.get("env", [])],
            "Labels": etiquetas, "NetworkDisabled": etapa == "scan",
            "HostConfig": {
                "NetworkMode": "none" if etapa == "scan" else config.DOCKER_RED,
                "Mounts": montajes, "Tmpfs": {"/tmp": TMPFS},
                "ReadonlyRootfs": True, "CapDrop": ["ALL"], "Privileged": False,
                "SecurityOpt": ["no-new-privileges:true"],
                "Memory": memoria, "MemorySwap": memoria, "NanoCpus": config.DOCKER_CPUS * 10 ** 9,
                "PidsLimit": 1024, "RestartPolicy": {"Name": "no"},
                "LogConfig": {"Type": "json-file", "Config": {"max-size": "10m", "max-file": "2"}}}}

    def validar(self, cuerpo: dict) -> None:
        """Rechaza contenedores fuera de la política, aunque los arme este mismo módulo."""
        hc = cuerpo.get("HostConfig") or {}
        etapa = (cuerpo.get("Labels") or {}).get("omega-stage")
        problemas = []
        if cuerpo.get("Image") not in self.imagenes:
            problemas.append("imagen no habilitada")
        if cuerpo.get("User") != USUARIO:
            problemas.append("usuario distinto de 10001")
        if (cuerpo.get("Labels") or {}).get(ETIQUETA) != "omega-v2":
            problemas.append("sin etiquetas de OMEGA")
        if hc.get("Privileged") or hc.get("CapAdd") or hc.get("CapDrop") != ["ALL"]:
            problemas.append("capacidades")
        if not hc.get("ReadonlyRootfs") or "no-new-privileges:true" not in (hc.get("SecurityOpt") or []):
            problemas.append("raíz escribible o escalada de privilegios")
        if any(hc.get(k) for k in ("Binds", "Devices", "PidMode", "IpcMode", "UsernsMode", "VolumesFrom",
                                   "Links", "PortBindings", "PublishAllPorts", "ExtraHosts")):
            problemas.append("acceso al host")
        if hc.get("NetworkMode") != ("none" if etapa == "scan" else config.DOCKER_RED):
            problemas.append("red no permitida para la etapa")
        if not hc.get("Memory") or not hc.get("NanoCpus") or not hc.get("PidsLimit"):
            problemas.append("sin límites de recursos")
        for m in hc.get("Mounts") or []:
            sub = (m.get("VolumeOptions") or {}).get("Subpath", "")
            if m.get("Type") != "volume" or m.get("Source") != config.DOCKER_VOLUMEN or not sub \
                    or ".." in sub.split("/") or sub.startswith("/"):
                problemas.append("montaje fuera del volumen de ejecución")
            if etapa == "scan" and CREDENCIAL.fullmatch(sub.split("/")[0]):
                problemas.append("el motor no puede ver la credencial")
        if problemas:
            raise ContenedorRechazado("Contenedor rechazado: " + ", ".join(dict.fromkeys(problemas)))

    def admitido(self, job: dict) -> dict:
        """El Job tal como quedó en Docker, para `kube.execution_details` y la interfaz."""
        copia = json.loads(json.dumps(job))
        copia["metadata"]["namespace"] = "docker"
        c = copia["spec"]["template"]["spec"]["containers"][0]
        c["resources"] = {"limits": {"cpu": str(config.DOCKER_CPUS),
                                     "memory": str(config.DOCKER_MEMORIA_MIB) + "Mi"}}
        return copia


def imagenes() -> list[str]:
    """Imágenes que el instalador debe descargar para el modo docker."""
    from .engines import CHECKOV_NATIVE_IMAGE, enabled_images
    return sorted({*enabled_images().values(), CHECKOV_NATIVE_IMAGE})


def main() -> None:
    if sys.argv[1:] == ["imagenes"]:
        print("\n".join(imagenes()))
    elif sys.argv[1:] == ["comprobar"]:
        print("Docker", Docker(imagenes=()).comprobar(), "accesible")
    else:
        raise SystemExit("Uso: python3 -m omega.ejecutor_docker imagenes|comprobar")


if __name__ == "__main__":
    main()
