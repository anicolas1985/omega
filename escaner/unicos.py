"""Pedidos de escaneo único: los crea la web y los atiende el programador del modo servicio.

Cada pedido es un JSON en config/unicos/<id>.json y pasa por estos estados:
  pendiente-analisis → analizando → analizado → pendiente-escaneo → escaneando → terminado
  (o error, cancelado o vencido en cualquier momento).

El token que se escribe en la web NUNCA va al JSON: se guarda en un archivo propio dentro de
/tmp/omega-unico (RAM en el contenedor), solo legible por Omega, y el programador lo borra al leerlo,
antes de clonar. Si nadie lo usa, se borra solo a la hora.
"""
from __future__ import annotations

import os
import re
import secrets
import shutil
import time
from datetime import datetime, timedelta
from pathlib import Path

from . import programacion as prog

TOKENS = Path(os.environ.get("OMEGA_TOKENS_TEMPORALES", "/tmp/omega-unico"))
ID_VALIDO = re.compile(r"^[0-9a-f]{16}$")
EN_CURSO = ("pendiente-analisis", "analizando", "pendiente-escaneo", "escaneando")
FINALES = ("terminado", "error", "cancelado", "vencido")
NOMBRES_ESTADO = {
    "pendiente-analisis": "En cola para analizar",
    "analizando": "Clonando y analizando el repo",
    "analizado": "Listo para elegir qué escanear",
    "pendiente-escaneo": "En cola para escanear",
    "escaneando": "Escaneando",
    "terminado": "Terminado",
    "error": "Con error",
    "cancelado": "Cancelado",
    "vencido": "Vencido (no se eligió qué escanear en 24 horas)",
}
VIGENCIA_ANALIZADO = timedelta(hours=24)
VIGENCIA_REGISTRO = timedelta(days=7)
VIGENCIA_TOKEN = 3600


class ErrorPedido(prog.ErrorProgramacion):
    pass


def carpeta(config: Path) -> Path:
    return config / "unicos"


def _ruta(config: Path, identificador: str) -> Path:
    if not ID_VALIDO.match(identificador or ""):
        raise ErrorPedido("Ese pedido no existe")
    return carpeta(config) / f"{identificador}.json"


def ahora_texto() -> str:
    return datetime.now().isoformat(timespec="seconds")


def crear(config: Path, datos: dict, token: str) -> str:
    """Guarda el pedido (sin token) y, aparte, el token temporal. Devuelve el id."""
    identificador = secrets.token_hex(8)
    if token:
        guardar_token(identificador, token)
    pedido = {**datos, "id": identificador, "estado": "pendiente-analisis", "creado": ahora_texto(),
              "actualizado": ahora_texto(), "mensaje": ""}
    with prog.bloqueo(config):
        prog.escribir(_ruta(config, identificador), pedido)
    despertar(config)
    return identificador


def leer(config: Path, identificador: str) -> dict:
    pedido = prog.leer(_ruta(config, identificador), None)
    if not isinstance(pedido, dict):
        raise ErrorPedido("Ese pedido no existe o ya se borró")
    return pedido


def actualizar(config: Path, identificador: str, **cambios) -> dict:
    with prog.bloqueo(config):
        pedido = leer(config, identificador)
        pedido.update(cambios, actualizado=ahora_texto())
        prog.escribir(_ruta(config, identificador), pedido)
    return pedido


def cambiar_estado(config: Path, identificador: str, desde: tuple[str, ...], hacia: str, **cambios) -> dict:
    """Cambia el estado solo si el pedido está en uno de `desde` (evita pisar algo que ya avanzó)."""
    with prog.bloqueo(config):
        pedido = leer(config, identificador)
        if pedido.get("estado") not in desde:
            raise ErrorPedido(f"El pedido está {NOMBRES_ESTADO.get(pedido.get('estado'), pedido.get('estado'))}")
        pedido.update(cambios, estado=hacia, actualizado=ahora_texto())
        prog.escribir(_ruta(config, identificador), pedido)
    return pedido


def listar(config: Path) -> list[dict]:
    pedidos = []
    for archivo in carpeta(config).glob("*.json"):
        pedido = prog.leer(archivo, None)
        if isinstance(pedido, dict) and ID_VALIDO.match(str(pedido.get("id", ""))):
            pedidos.append(pedido)
    return sorted(pedidos, key=lambda p: p.get("creado", ""), reverse=True)


def despertar(config: Path) -> None:
    """Avisa al servicio que hay algo para atender, sin esperar al minuto siguiente."""
    (config / ".despertar").touch()


# ---------------------------------------------------------------- token temporal

def guardar_token(identificador: str, token: str) -> None:
    TOKENS.mkdir(parents=True, exist_ok=True)
    TOKENS.chmod(0o700)
    ruta = TOKENS / identificador
    descriptor = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as archivo:
        archivo.write(token)


def tomar_token(identificador: str) -> str:
    """Lee el token y lo borra en el mismo paso: se usa una sola vez."""
    ruta = TOKENS / identificador
    try:
        token = ruta.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    finally:
        ruta.unlink(missing_ok=True)
    return token


def descartar_token(identificador: str) -> None:
    (TOKENS / identificador).unlink(missing_ok=True)


# ---------------------------------------------------------------- limpieza

def limpiar(config: Path, repos_unicos: Path, ahora: datetime | None = None) -> None:
    """Vence lo que quedó sin elegir, y borra tokens, registros viejos y clones de versiones anteriores a 1.3.0.

    Desde 1.3.0 el repo clonado queda en la carpeta de repos disponibles para volver a escanearlo: no se borra solo.
    """
    ahora = ahora or datetime.now()
    vigentes = set()
    for pedido in listar(config):
        identificador = pedido["id"]
        actualizado = datetime.fromisoformat(pedido.get("actualizado") or pedido.get("creado"))
        estado = pedido.get("estado")
        if estado == "analizado" and ahora - actualizado > VIGENCIA_ANALIZADO:
            actualizar(config, identificador, estado="vencido", mensaje="No se eligió qué escanear en 24 horas")
            estado = "vencido"
        if estado in FINALES:
            shutil.rmtree(repos_unicos / identificador, ignore_errors=True)
            descartar_token(identificador)
            if ahora - actualizado > VIGENCIA_REGISTRO:
                _ruta(config, identificador).unlink(missing_ok=True)
        else:
            vigentes.add(identificador)
    if repos_unicos.is_dir():
        for clon in repos_unicos.iterdir():
            if clon.name not in vigentes:
                shutil.rmtree(clon, ignore_errors=True)
    if TOKENS.is_dir():
        for archivo in TOKENS.iterdir():
            if archivo.name not in vigentes or time.time() - archivo.stat().st_mtime > VIGENCIA_TOKEN:
                archivo.unlink(missing_ok=True)
