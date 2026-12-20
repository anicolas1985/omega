"""Tokens que OMEGA guarda en Secrets de Kubernetes desde Ajustes, sin consola ni kubectl.

En Docker local (OMEGA_EJECUTOR=docker) no hay Secrets: cada clave queda como archivo 0600 en las mismas
ruta que lee OMEGA (OMEGA_DEFECTDOJO_TOKEN_FILE), dentro del volumen de datos.

- Solo los cambia quien tiene el permiso «ajustes» (lo valida la API, no la pantalla).
- El Core solo puede crear y actualizar (patch) los Secrets de NOMBRES en omega-system: el RBAC no le da
  get ni list sobre ningún Secret, y una ValidatingAdmissionPolicy le impide crear otros nombres o tipos.
- OMEGA lee los valores como archivos montados; Kubernetes los actualiza solo, con hasta ~2 minutos de demora.
- El valor nunca vuelve a la pantalla ni se guarda en la base, en el log ni en la auditoría: queda quién
  cambió qué token y cuándo.
"""
from __future__ import annotations

import base64
import os
import re
import urllib.error
from pathlib import Path

from . import auth, config
from .errores import EntradaInvalida

NS = config.NS_SYSTEM
DEFECTDOJO = "omega-defectdojo"
# Los tokens de Git van en la bóveda (omega/boveda.py), por alias.
NOMBRES = (DEFECTDOJO,)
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
    return config.DEFECTDOJO_TOKEN_FILE.parent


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
