"""Actualización de las bases offline de Trivy, Grype y OSV desde Ajustes, sin comandos.

El Core solo encola el pedido. El Worker lo ejecuta en omega-exec con tres clases de Job:
  bajar   imagen del motor, salida de red solo a los hosts de su base (omega-bases-egress), escribe
          únicamente en nuevo/<pedido>/<motor> del PVC omega-bases-offline;
  preparar/activar imagen del backend, sin red. Preparar crea la carpeta de descarga; activar valida lo bajado, arma un lote nuevo (lo demás por enlace duro
          desde el lote activo), escribe SHA256SUMS y cambia el enlace current de forma atómica.
Si algo falla, el lote activo no cambia. El Core nunca monta el volumen ni guarda credenciales.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import data
from .errores import EntradaInvalida

MOTORES = ("trivy", "grype", "osv")
NOMBRE = {"trivy": "Trivy", "grype": "Grype", "osv": "OSV"}
# Hosts de descarga de cada base. Deben coincidir con infra/k8s/omega-exec/bases-egress-policy.yaml
# (tests/test_bases_un_click.py lo verifica).
HOSTS = {
    "trivy": ("mirror.gcr.io", "ghcr.io", "pkg-containers.githubusercontent.com"),
    "grype": ("grype.anchore.io",),
    "osv": ("osv-vulnerabilities.storage.googleapis.com",),
}
PEDIDO = re.compile(r"^ba-[a-f0-9]{20}$")
LOTE = re.compile(r"^lote-([0-9]{8}T[0-9]{6}Z)-[a-zA-Z0-9]{8}$")
# Lo mínimo que cada motor necesita para escanear sin red.
REQUERIDOS = {"trivy": ("db/trivy.db", "db/metadata.json", "java-db/trivy-java.db", "java-db/metadata.json")}
CONSERVAR = 3  # lotes en disco: el activo y dos anteriores para volver atrás


def initialize(con) -> None:
    con.execute("""CREATE TABLE IF NOT EXISTS bases_actualizaciones(
      id TEXT PRIMARY KEY, motor TEXT NOT NULL, estado TEXT NOT NULL, usuario TEXT NOT NULL,
      pedido TEXT NOT NULL, fin TEXT, lote TEXT, nota TEXT NOT NULL DEFAULT '')""")


def _ahora() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def pedir(motor: str, usuario: str) -> dict:
    if motor not in MOTORES:
        raise EntradaInvalida("Motor de base desconocido: usá trivy, grype u osv")
    fila = {"id": "ba-" + secrets.token_hex(10), "motor": motor, "estado": "en_cola",
            "usuario": usuario, "pedido": _ahora()}
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        # Una sola a la vez: todas comparten el enlace current.
        if con.execute("SELECT 1 FROM bases_actualizaciones WHERE estado IN ('en_cola','en_curso')").fetchone():
            raise EntradaInvalida("Ya hay una actualización de bases en curso; esperá a que termine")
        con.execute("INSERT INTO bases_actualizaciones(id,motor,estado,usuario,pedido) VALUES(?,?,?,?,?)",
                    tuple(fila.values()))
    return fila


def tomar() -> dict | None:
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        fila = con.execute("SELECT * FROM bases_actualizaciones WHERE estado='en_cola' ORDER BY pedido LIMIT 1").fetchone()
        if fila:
            con.execute("UPDATE bases_actualizaciones SET estado='en_curso' WHERE id=?", (fila["id"],))
    return dict(fila) if fila else None


def terminar(pedido: str, estado: str, nota: str = "", lote: str | None = None) -> None:
    with data.connect() as con:
        con.execute("UPDATE bases_actualizaciones SET estado=?,fin=?,nota=?,lote=? WHERE id=?",
                    (estado, _ahora(), nota[:1000], lote, pedido))


def interrumpir() -> None:
    with data.connect() as con:
        con.execute("UPDATE bases_actualizaciones SET estado='fallida',fin=?,nota=? WHERE estado='en_curso'",
                    (_ahora(), "El Worker se reinició durante la actualización; el lote activo no cambió"))


def fecha_lote(lote: str) -> str:
    return datetime.strptime(LOTE.fullmatch(lote).group(1), "%Y%m%dT%H%M%SZ").strftime("%Y-%m-%dT%H:%M:%SZ")


def estado() -> dict:
    """Último pedido de cada motor y la fecha del último lote activado desde OMEGA."""
    with data.connect() as con:
        return _estado(con)


def _estado(con) -> dict:
    motores = {}
    for motor in MOTORES:
        fila = con.execute("SELECT id,motor,estado,usuario,pedido,fin,nota FROM bases_actualizaciones WHERE motor=? "
                           "ORDER BY pedido DESC LIMIT 1", (motor,)).fetchone()
        ok = con.execute("SELECT fin FROM bases_actualizaciones WHERE motor=? AND estado='lista' "
                         "ORDER BY fin DESC LIMIT 1", (motor,)).fetchone()
        motores[motor] = {"ultimo": dict(fila) if fila else None, "actualizada": ok["fin"] if ok else None}
    lote = con.execute("SELECT lote FROM bases_actualizaciones WHERE estado='lista' ORDER BY fin DESC LIMIT 1").fetchone()
    en_curso = any(m["ultimo"] and m["ultimo"]["estado"] in ("en_cola", "en_curso") for m in motores.values())
    return {"motores": motores, "en_curso": en_curso, "fecha_lote": fecha_lote(lote["lote"]) if lote else None}


def nuevo_lote() -> str:
    return "lote-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)


# ---- Paso «activar»: corre en el Job sin red, con el PVC montado en /bases ----

def _archivos(raiz: Path):
    for actual, dirs, archivos in os.walk(raiz, followlinks=False):
        for nombre in dirs + archivos:
            ruta = Path(actual, nombre)
            if ruta.is_symlink():
                raise ValueError("La descarga contiene enlaces simbólicos: " + str(ruta.relative_to(raiz)))
        for nombre in archivos:
            yield Path(actual, nombre)


def validar(motor: str, carpeta: Path) -> None:
    archivos = [p for p in _archivos(carpeta) if p.is_file()]
    if not any(p.stat().st_size for p in archivos):
        raise ValueError(f"La descarga de {NOMBRE[motor]} quedó vacía")
    for requerido in REQUERIDOS.get(motor, ()):
        if not (carpeta / requerido).is_file() or not (carpeta / requerido).stat().st_size:
            raise ValueError(f"Falta {requerido} en la descarga de {NOMBRE[motor]}")


def preparar(raiz: Path, pedido: str, motor: str) -> Path:
    """Crea la carpeta de descarga con el usuario del Job: si la creara kubelet para el subPath, quedaría de root."""
    if not PEDIDO.fullmatch(pedido) or motor not in MOTORES:
        raise ValueError("Parámetros inválidos")
    shutil.rmtree(raiz / "nuevo", ignore_errors=True)  # restos de pedidos fallidos: hay uno solo a la vez
    carpeta = raiz / "nuevo" / pedido / motor
    carpeta.mkdir(parents=True)
    return carpeta


def activar(raiz: Path, pedido: str, motor: str, lote: str) -> Path:
    if not PEDIDO.fullmatch(pedido) or motor not in MOTORES or not LOTE.fullmatch(lote):
        raise ValueError("Parámetros inválidos")
    descarga = raiz / "nuevo" / pedido / motor
    validar(motor, descarga)
    destino = raiz / lote
    destino.mkdir()
    actual = raiz / "current"
    for m in MOTORES:
        if m == motor:
            descarga.rename(destino / m)
        elif (actual / m).is_dir():
            # Enlaces duros: el lote nuevo no duplica en disco las bases que no cambian.
            shutil.copytree(actual / m, destino / m, copy_function=os.link, symlinks=False)
    sumas = []
    for ruta in sorted(_archivos(destino)):
        if ruta.is_file():
            with ruta.open("rb") as f:
                sumas.append(hashlib.file_digest(f, "sha256").hexdigest() + "  " + ruta.relative_to(destino).as_posix())
    (destino / "SHA256SUMS").write_text("\n".join(sumas) + "\n")
    for ruta in [destino, *destino.rglob("*")]:
        ruta.chmod(0o755 if ruta.is_dir() else 0o644)
    temporal = raiz / (lote + ".link")
    temporal.symlink_to(lote)
    os.replace(temporal, actual)  # cambio atómico: los montajes ya hechos conservan su lote
    shutil.rmtree(raiz / "nuevo", ignore_errors=True)
    for viejo in sorted((p for p in raiz.iterdir() if LOTE.fullmatch(p.name) and p.is_dir() and not p.is_symlink()),
                        reverse=True)[CONSERVAR:]:
        shutil.rmtree(viejo, ignore_errors=True)
    return destino


# ---- Jobs ----

def _job(nombre: str, pedido: str, rol: str, imagen: str, comando: list[str], montaje: dict,
         env: list[dict], ns: str) -> dict:
    etiquetas = {"app.kubernetes.io/part-of": "omega-v2", "omega-role": rol, "omega-bases": pedido}
    return {
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"name": nombre, "namespace": ns, "labels": etiquetas},
        "spec": {"backoffLimit": 0, "activeDeadlineSeconds": 1800, "ttlSecondsAfterFinished": 3600,
                 "template": {"metadata": {"labels": etiquetas}, "spec": {
                     "restartPolicy": "Never", "automountServiceAccountToken": False,
                     "imagePullSecrets": [{"name": "omega-registry"}],
                     "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
                                         "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [{
                         "name": "bases", "image": imagen, "imagePullPolicy": "IfNotPresent",
                         "command": comando, "env": [{"name": "HOME", "value": "/tmp"}, *env],
                         "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                             "capabilities": {"drop": ["ALL"]}},
                         "resources": {"requests": {"cpu": "250m", "memory": "512Mi", "ephemeral-storage": "256Mi"},
                                       "limits": {"cpu": "2", "memory": "3Gi", "ephemeral-storage": "2Gi"}},
                         "volumeMounts": [montaje, {"name": "tmp", "mountPath": "/tmp"}]}],
                     "volumes": [{"name": "bases", "persistentVolumeClaim": {"claimName": "omega-bases-offline"}},
                                 {"name": "tmp", "emptyDir": {"sizeLimit": "1Gi"}}]}}}}


def jobs(pedido: str, motor: str, lote: str, imagenes: dict, backend: str, ns: str) -> list[dict]:
    """Los Jobs de un pedido, en orden. La política omega-worker-bases fija esta misma forma."""
    if not PEDIDO.fullmatch(pedido) or motor not in MOTORES or not LOTE.fullmatch(lote):
        raise ValueError("Pedido de bases inválido")
    sufijo = pedido[3:]
    montaje = {"name": "bases", "mountPath": "/data", "subPath": f"nuevo/{pedido}/{motor}"}
    env = []
    if motor == "trivy":
        imagen = imagenes["trivy"]
        bajadas = [["trivy", "image", "--download-db-only", "--cache-dir", "/data", "--no-progress"],
                   ["trivy", "image", "--download-java-db-only", "--cache-dir", "/data", "--no-progress"]]
    elif motor == "grype":
        imagen = imagenes["grype"]
        bajadas = [["grype", "db", "update"]]
        env = [{"name": "GRYPE_DB_CACHE_DIR", "value": "/data"}]
    else:
        imagen = imagenes["osv"]
        bajadas = [["python3", "/opt/secops/app/tareas/bases_osv.py", "/data"]]
    lista = [_job(f"omega-bases-{sufijo}-preparar", pedido, "bases", backend,
                  ["python3", "-m", "omega.bases", "preparar", pedido, motor],
                  {"name": "bases", "mountPath": "/bases"}, [], ns)]
    lista += [_job(f"omega-bases-{sufijo}-bajar{i + 1}", pedido, "bases-red", imagen, cmd, montaje, env, ns)
             for i, cmd in enumerate(bajadas)]
    lista.append(_job(f"omega-bases-{sufijo}-activar", pedido, "bases", backend,
                      ["python3", "-m", "omega.bases", "activar", pedido, motor, lote],
                      {"name": "bases", "mountPath": "/bases"}, [], ns))
    return lista


def main(argv: list[str]) -> int:
    if not ((len(argv) == 3 and argv[0] == "preparar") or (len(argv) == 4 and argv[0] == "activar")):
        print("Uso: python3 -m omega.bases preparar <pedido> <motor> | activar <pedido> <motor> <lote>", file=sys.stderr)
        return 2
    paso = preparar if argv[0] == "preparar" else activar
    try:
        destino = paso(Path("/bases"), *argv[1:])
    except (OSError, ValueError) as exc:
        print("No se pudo", argv[0], "el lote:", exc, file=sys.stderr)
        return 1
    print(argv[0], "listo:", destino.name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
