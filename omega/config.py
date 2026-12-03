"""Configuración de OMEGA: todas las variables de entorno propias se leen acá.

Cada módulo toma de aquí su valor (`data.ROOT`, `auth.BOOTSTRAP_FILE`, …) y lo conserva como atributo
propio, así las pruebas pueden reemplazarlo. `arrancar()` se llama al iniciar el Core y el Worker:
detiene el proceso con un mensaje claro si un valor no tiene el formato esperado y deja en el log la
configuración efectiva, sin secretos. Las variables `KUBERNETES_*` las inyecta Kubernetes y se leen
en `kube.py`.
"""
from __future__ import annotations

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
DEFAULT_CORE_URL = "http://omega-v2-core.omega-system.svc.cluster.local:8080"
CORE_URL = os.getenv("OMEGA_CORE_URL", DEFAULT_CORE_URL)
BOOTSTRAP_ADMIN_FILE = Path(os.getenv("OMEGA_BOOTSTRAP_ADMIN_FILE", "/run/omega-auth/admin-password"))
OIDC_SECRET_FILE = Path(os.getenv("OMEGA_OIDC_SECRET_FILE", "/run/omega-oidc/client-secret"))
OIDC_MIN_RSA_BITS = _entero("OMEGA_OIDC_MIN_RSA_BITS", 2048)
DEFECTDOJO_TOKEN_FILE = Path(os.getenv("OMEGA_DEFECTDOJO_TOKEN_FILE", "/run/omega-defectdojo/token"))
# Tokens de Git de las programaciones: un archivo por repositorio, montado desde el Secret omega-schedule-git
# (lo escribe OMEGA desde Ajustes; ver omega/secretos.py). Ya no se leen de variables de entorno.
SCHEDULE_GIT_DIR = Path(os.getenv("OMEGA_SCHEDULE_GIT_DIR", "/run/omega-schedule-git"))
# El Worker actualiza este archivo en cada vuelta de su ciclo; la sonda de vida lo controla.
WORKER_LATIDO = Path(os.getenv("OMEGA_WORKER_LATIDO", "/tmp/omega-worker-latido"))
WORKER_MAX_EVALUACIONES = _entero("OMEGA_WORKER_MAX_EVALUACIONES", 2)
WORKER_MAX_MOTORES = _entero("OMEGA_WORKER_MAX_MOTORES", 1)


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
    if rol == "worker":
        if not CORE_URL.startswith(("http://", "https://")):
            problemas.append("OMEGA_CORE_URL debe empezar con http:// o https://")
        if WORKER_MAX_EVALUACIONES is None or not 1 <= WORKER_MAX_EVALUACIONES <= 4:
            problemas.append("OMEGA_WORKER_MAX_EVALUACIONES debe ser un entero entre 1 y 4")
        if WORKER_MAX_MOTORES is None or not 1 <= WORKER_MAX_MOTORES <= 2:
            problemas.append("OMEGA_WORKER_MAX_MOTORES debe ser un entero entre 1 y 2")
    return problemas


def resumen(rol: str) -> str:
    """Configuración efectiva para el log, sin secretos."""
    campos = {"rol": rol, "datos": str(DATA), "version": RELEASE}
    if rol == "core":
        campos.update(puerto=PORT, cookie_segura=COOKIE_SECURE, inteligencia_en_fondo=INTELIGENCIA_FONDO,
                      oidc_rsa_min=OIDC_MIN_RSA_BITS)
    else:
        campos.update(latido=str(WORKER_LATIDO), evaluaciones_simultaneas=WORKER_MAX_EVALUACIONES,
                      motores_por_evaluacion=WORKER_MAX_MOTORES)
    return " · ".join(f"{k}={v}" for k, v in campos.items())


def avisos(rol: str) -> list[str]:
    """Configuración que no impide arrancar pero conviene corregir."""
    if rol == "core" and os.environ.get("OMEGA_SCHEDULE_GIT_TOKENS"):
        return ["OMEGA_SCHEDULE_GIT_TOKENS ya no se usa y se ignora: los tokens de Git se cargan en Ajustes y "
                "quedan en el Secret omega-schedule-git. Quitá la variable del Deployment."]
    return []


def arrancar(rol: str) -> None:
    problemas = errores(rol)
    if problemas:
        raise SystemExit("OMEGA: configuración inválida: " + "; ".join(problemas))
    for aviso in avisos(rol):
        print("OMEGA config, aviso:", aviso, flush=True)
    print("OMEGA config:", resumen(rol), flush=True)
