"""Configuración de OMEGA: todas las variables de entorno propias se leen acá.

Cada módulo toma de aquí su valor (`data.ROOT`, `auth.BOOTSTRAP_FILE`, …) y lo conserva como atributo
propio, así las pruebas pueden reemplazarlo. `arrancar()` se llama al iniciar el Core y el Worker:
detiene el proceso con un mensaje claro si un valor no tiene el formato esperado y deja en el log la
configuración efectiva, sin secretos. Las variables `KUBERNETES_*` las inyecta Kubernetes y se leen
en `kube.py`.
"""
from __future__ import annotations

import json
import os
from pathlib import Path


def _entero(nombre: str, defecto: int) -> int | None:
    """Valor entero de la variable, el defecto si no está, o None si no es un entero."""
    texto = os.getenv(nombre)
    if texto is None or texto == "":
        return defecto
    return int(texto) if texto.strip().isdecimal() else None


DATA = Path(os.getenv("OMEGA_DATA") or "/datos")
IMAGE = os.getenv("OMEGA_IMAGE", "")
PORT = _entero("OMEGA_PORT", 8080)
RELEASE = os.getenv("OMEGA_RELEASE", "development")
COOKIE_SECURE = os.getenv("OMEGA_COOKIE_SECURE") == "1"
INTELIGENCIA_FONDO = os.getenv("OMEGA_INTELIGENCIA_FONDO", "1") == "1"
CORE_URL = os.getenv("OMEGA_CORE_URL", "http://omega-v2-core.omega-system.svc.cluster.local:8080")
BOOTSTRAP_ADMIN_FILE = Path(os.getenv("OMEGA_BOOTSTRAP_ADMIN_FILE", "/run/omega-auth/admin-password"))
OIDC_SECRET_FILE = Path(os.getenv("OMEGA_OIDC_SECRET_FILE", "/run/omega-oidc/client-secret"))
OIDC_MIN_RSA_BITS = _entero("OMEGA_OIDC_MIN_RSA_BITS", 2048)
DEFECTDOJO_TOKEN_FILE = Path(os.getenv("OMEGA_DEFECTDOJO_TOKEN_FILE", "/run/omega-defectdojo/token"))
# El Worker actualiza este archivo en cada vuelta de su ciclo; la sonda de vida lo controla.
WORKER_LATIDO = Path(os.getenv("OMEGA_WORKER_LATIDO", "/tmp/omega-worker-latido"))


def schedule_git_tokens() -> dict[str, str]:
    """Tokens de Git por repositorio para las programaciones. Es secreto: se lee al usarlo, no se guarda."""
    try:
        valor = json.loads(os.environ.get("OMEGA_SCHEDULE_GIT_TOKENS", "{}"))
    except ValueError:
        return {}
    return valor if isinstance(valor, dict) else {}


def errores(rol: str) -> list[str]:
    """Problemas de configuración para el rol `core` o `worker`. Lista vacía si todo está bien."""
    problemas = []
    if not DATA.is_absolute():
        problemas.append("OMEGA_DATA debe ser una ruta absoluta")
    if rol == "core":
        if PORT is None or not 1 <= PORT <= 65535:
            problemas.append("OMEGA_PORT debe ser un puerto entre 1 y 65535")
        if OIDC_MIN_RSA_BITS is None or OIDC_MIN_RSA_BITS < 2048:
            problemas.append("OMEGA_OIDC_MIN_RSA_BITS debe ser un entero de al menos 2048")
        texto = os.environ.get("OMEGA_SCHEDULE_GIT_TOKENS")
        if texto:
            try:
                ok = isinstance(json.loads(texto), dict)
            except ValueError:
                ok = False
            if not ok:
                problemas.append("OMEGA_SCHEDULE_GIT_TOKENS debe ser un objeto JSON {repositorio: token}")
    if rol == "worker" and not CORE_URL.startswith(("http://", "https://")):
        problemas.append("OMEGA_CORE_URL debe empezar con http:// o https://")
    return problemas


def resumen(rol: str) -> str:
    """Configuración efectiva para el log, sin secretos."""
    campos = {"rol": rol, "datos": str(DATA), "version": RELEASE}
    if rol == "core":
        campos.update(puerto=PORT, cookie_segura=COOKIE_SECURE, inteligencia_en_fondo=INTELIGENCIA_FONDO,
                      oidc_rsa_min=OIDC_MIN_RSA_BITS)
    else:
        campos.update(latido=str(WORKER_LATIDO))
    return " · ".join(f"{k}={v}" for k, v in campos.items())


def arrancar(rol: str) -> None:
    problemas = errores(rol)
    if problemas:
        raise SystemExit("OMEGA: configuración inválida: " + "; ".join(problemas))
    print("OMEGA config:", resumen(rol), flush=True)
