"""Tokens que OMEGA guarda en Secrets de Kubernetes desde Ajustes, sin consola ni kubectl.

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

NS = "omega-system"
DEFECTDOJO = "omega-defectdojo"
GIT = "omega-schedule-git"
NOMBRES = (DEFECTDOJO, GIT)
COLECCION = "/api/v1/namespaces/" + NS + "/secrets"
CLAVE = re.compile(r"[-._a-zA-Z0-9]{1,253}")
TOKEN = re.compile(r"[\x21-\x7e]{8,512}")  # ASCII imprimible, sin espacios ni saltos de línea
DEMORA = "Kubernetes lo aplica en hasta 2 minutos; mientras tanto puede seguir figurando el estado anterior."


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


def escribir(nombre: str, clave: str, valor: str | None, *, cliente=None) -> None:
    """Pone (o quita, con None) una clave del Secret, sin leerlo. Lo crea si todavía no existe."""
    if nombre not in NOMBRES or not CLAVE.fullmatch(clave):
        raise EntradaInvalida("Secret o clave no permitidos")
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
        return {"guardado": True, "aviso": DEMORA}
    escribir(DEFECTDOJO, "token", _validar_token(obj.get("token")), cliente=cliente)
    auth.audit(actor, "ajustes.token", "defectdojo", "token reemplazado")
    return {"guardado": True, "aviso": DEMORA}


# Git de las programaciones ------------------------------------------------------------------------------

def clave_repositorio(url: str) -> str:
    """Nombre de archivo del token de un repositorio: la URL no es una clave válida de Secret."""
    return "repo-" + hashlib.sha256(url.encode()).hexdigest()[:40]


def validar_repositorio(url: object) -> str:
    """URL canónica, igual a la que guarda una fuente Git (git_source): host en minúsculas y sin «.git» final.

    Si no coincidiera, el token se guardaría con otra clave y la programación no lo encontraría.
    """
    from .web.git_source import PROVIDERS, normalize_project
    error = "El repositorio debe ser https://github.com/grupo/repo o https://gitlab.com/grupo/repo"
    if not isinstance(url, str) or len(url.strip()) > 400:
        raise EntradaInvalida(error)
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower()
    proveedor = {dominio: nombre for nombre, dominio in PROVIDERS.items()}.get(host)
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
        return {"guardado": True, "aviso": DEMORA}
    escribir(GIT, clave_repositorio(url), _validar_token(obj.get("token")), cliente=cliente)
    auth.audit(actor, "ajustes.token", url, "token de Git reemplazado")
    return {"guardado": True, "aviso": DEMORA}
