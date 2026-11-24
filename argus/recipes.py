"""Definiciones compartidas por la biblioteca, el historial y el ejecutor."""
import os
from datetime import datetime, timezone

SCRIPTS = {"k8s-control-health": "/app/collector.py", "kubescape": "/app/kubescape_scan.py"}
ACCOUNT = "argus-collector"
UID = 12002


def recipe(tool, timeout=None, unbuffered=False):
    if tool not in SCRIPTS:
        raise ValueError("Función desconocida")
    seconds = int(os.environ.get("ARGUS_EXECUTION_TIMEOUT", "600")) if timeout is None else timeout
    if type(seconds) is not int or not 30 <= seconds <= 1800:
        raise ValueError("El límite debe estar entre 30 y 1800 segundos")
    if type(unbuffered) is not bool:
        raise ValueError("Opción de salida inválida")
    return {"tool": tool, "unbuffered": unbuffered, "argv": ["python3", *(["-u"] if unbuffered else []), SCRIPTS[tool], "{execution_id}"],
            "service_account": ACCOUNT, "uid": UID, "timeout": seconds}


def future(value):
    if not isinstance(value, str):
        raise ValueError("Indicá fecha, hora y zona horaria")
    date = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if date.tzinfo is None or date <= datetime.now(timezone.utc):
        raise ValueError("Elegí una fecha futura con zona horaria")
    return date.astimezone(timezone.utc).isoformat()
