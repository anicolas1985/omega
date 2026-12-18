"""Tokens que OMEGA guarda en Secrets de Kubernetes desde Ajustes, sin consola ni kubectl.

En Docker local (OMEGA_EJECUTOR=docker) no hay Secrets: cada clave queda como archivo 0600 en las mismas
rutas que lee OMEGA (OMEGA_DEFECTDOJO_TOKEN_FILE y OMEGA_SCHEDULE_GIT_DIR), dentro del volumen de datos.

- Solo los cambia quien tiene el permiso «ajustes» (lo valida la API, no la pantalla).
- El Core solo puede crear y actualizar (patch) los Secrets de NOMBRES en omega-system: el RBAC no le da
  get ni list sobre ningún Secret, y una ValidatingAdmissionPolicy le impide crear otros nombres o tipos.
- OMEGA lee los valores como archivos montados; Kubernetes los actualiza solo, con hasta ~2 minutos de demora.
- El valor nunca vuelve a la pantalla ni se guarda en la base, en el log ni en la auditoría: queda quién
  cambió qué token y cuándo.
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import urllib.error
from pathlib import Path
from urllib.parse import urlsplit

from . import auth, config, data
from .errores import EntradaInvalida

NS = config.NS_SYSTEM
DEFECTDOJO = "omega-defectdojo"
GIT = "omega-schedule-git"
NOMBRES = (DEFECTDOJO, GIT)
COLECCION = "/api/v1/namespaces/" + NS + "/secrets"
CLAVE = re.compile(r"[-._a-zA-Z0-9]{1,253}")
TOKEN = re.compile(r"[\x21-\x7e]{8,512}")  # ASCII imprimible, sin espacios ni saltos de línea
DEMORA = "Kubernetes lo aplica en hasta 2 minutos; mientras tanto puede seguir figurando el estado anterior."


def aviso() -> str:
    return DEMORA if config.EJECUTOR == "kubernetes" else "OMEGA usa el token nuevo desde ahora."


class SinAcceso(RuntimeError):
    """OMEGA no corre en Kubernetes o no tiene la cuenta de servicio con permiso para escribir el Secret."""


def _cliente():
    if not os.environ.get("KUBERNETES_SERVICE_HOST"):
        raise SinAcceso("OMEGA no está corriendo en Kubernetes: no puede guardar el token en un Secret")
    from .kube import SVC, Kubernetes
    if not (SVC / "token").is_file():
        raise SinAcceso("El Core no tiene cuenta de servicio para guardar tokens en Secrets")
    return Kubernetes()


def _validar_token(valor: object) -> str:
    if not isinstance(valor, str) or not TOKEN.fullmatch(valor.strip()):
        raise EntradaInvalida("El token debe tener entre 8 y 512 caracteres imprimibles, sin espacios")
    return valor.strip()


def carpeta(nombre: str) -> Path:
    """Carpeta donde OMEGA lee las claves del Secret: la misma que monta Kubernetes."""
    return config.DEFECTDOJO_TOKEN_FILE.parent if nombre == DEFECTDOJO else config.SCHEDULE_GIT_DIR


def escribir_archivo(nombre: str, clave: str, valor: str | None) -> None:
    """Modo docker: cada clave es un archivo 0600 en el volumen de datos, escrito de forma atómica."""
    destino = carpeta(nombre)
    try:
        destino.mkdir(mode=0o700, parents=True, exist_ok=True)
        archivo = destino / clave
        if valor is None:
            archivo.unlink(missing_ok=True)
            return
        temporal = destino / ("." + clave + ".tmp")
        temporal.unlink(missing_ok=True)
        fd = os.open(temporal, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(valor)
        os.replace(temporal, archivo)
    except OSError:
        raise SinAcceso("No se pudo guardar el token en " + str(destino) + ": revisá el volumen de datos") from None


def escribir(nombre: str, clave: str, valor: str | None, *, cliente=None) -> None:
    """Pone (o quita, con None) una clave del Secret, sin leerlo. Lo crea si todavía no existe."""
    if nombre not in NOMBRES or not CLAVE.fullmatch(clave):
        raise EntradaInvalida("Secret o clave no permitidos")
    if cliente is None and config.EJECUTOR == "docker":
        escribir_archivo(nombre, clave, valor)
        return
    k = cliente or _cliente()
    cambio = {"data": {clave: None if valor is None else base64.b64encode(valor.encode()).decode()}}
    try:
        respuesta = k.request("PATCH", COLECCION + "/" + nombre, cambio, content_type="application/merge-patch+json")
        if respuesta.get("_missing"):
            if valor is None:
                return
            k.request("POST", COLECCION, {
                "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
                "metadata": {"name": nombre, "namespace": NS, "labels": {"app.kubernetes.io/managed-by": "omega"}},
                "data": cambio["data"]})
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise SinAcceso("Kubernetes rechazó el cambio: revisá la cuenta de servicio y el RBAC del Core") from None
        raise SinAcceso(f"Kubernetes respondió HTTP {exc.code} al guardar el token") from None
    except OSError:
        raise SinAcceso("No se pudo conectar con la API de Kubernetes") from None


# DefectDojo ---------------------------------------------------------------------------------------------

def guardar_token_defectdojo(actor: str, obj: dict, *, cliente=None) -> dict:
    if obj.get("quitar") is True:
        escribir(DEFECTDOJO, "token", None, cliente=cliente)
        auth.audit(actor, "ajustes.token", "defectdojo", "token quitado")
        return {"guardado": True, "aviso": aviso()}
    escribir(DEFECTDOJO, "token", _validar_token(obj.get("token")), cliente=cliente)
    auth.audit(actor, "ajustes.token", "defectdojo", "token reemplazado")
    return {"guardado": True, "aviso": aviso()}


# Git de las programaciones ------------------------------------------------------------------------------

def clave_repositorio(url: str) -> str:
    """Nombre de archivo del token de un repositorio: la URL no es una clave válida de Secret."""
    return "repo-" + hashlib.sha256(url.encode()).hexdigest()[:40]


def validar_repositorio(url: object) -> str:
    """URL canónica, igual a la que guarda una fuente Git (git_source): host en minúsculas y sin «.git» final.

    Si no coincidiera, el token se guardaría con otra clave y la programación no lo encontraría.
    """
    from .web.git_source import PROVIDERS, normalize_project, provider_for
    error = f"El repositorio debe ser https://github.com/grupo/repo o https://{PROVIDERS['gitlab']}/grupo/repo"
    if not isinstance(url, str) or len(url.strip()) > 400:
        raise EntradaInvalida(error)
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower()
    proveedor = provider_for(host)
    if (parts.scheme.lower() != "https" or not proveedor or parts.username or parts.password or parts.port
            or parts.query or parts.fragment):
        raise EntradaInvalida(error)
    proyecto = normalize_project(proveedor, "https://" + host + parts.path)
    if len([p for p in proyecto.split("/") if p]) < 2:
        raise EntradaInvalida(error)
    return "https://" + host + "/" + proyecto


def token_git(url: str) -> str:
    """Token de lectura del repositorio para las programaciones; vacío si no hay."""
    archivo = config.SCHEDULE_GIT_DIR / clave_repositorio(url)
    try:
        return archivo.read_text().strip()
    except OSError:
        return ""


def repositorios_programados() -> list[str]:
    with data.connect() as con:
        if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schedules'").fetchone():
            return []
        rows = con.execute(
            "SELECT DISTINCT r.repository FROM schedules s JOIN input_revisions r "
            "ON r.input_id=json_extract(s.payload,'$.input_id') ORDER BY r.repository").fetchall()
    return [r["repository"] for r in rows]


def estado_git() -> list[dict]:
    """Repositorios con programaciones y si tienen token (nunca el valor)."""
    return [{"repositorio": url, "configurado": bool(token_git(url))} for url in repositorios_programados()]


def guardar_token_git(actor: str, obj: dict, *, cliente=None) -> dict:
    url = validar_repositorio(obj.get("repositorio"))
    if obj.get("quitar") is True:
        escribir(GIT, clave_repositorio(url), None, cliente=cliente)
        auth.audit(actor, "ajustes.token", url, "token de Git quitado")
        return {"guardado": True, "aviso": aviso()}
    escribir(GIT, clave_repositorio(url), _validar_token(obj.get("token")), cliente=cliente)
    auth.audit(actor, "ajustes.token", url, "token de Git reemplazado")
    return {"guardado": True, "aviso": aviso()}
