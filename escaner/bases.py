"""Fecha de las bases de vulnerabilidades de Trivy y Grype."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from .ejecucion import EntornoHerramientas, ejecutar_breve

ANTIGUEDAD_MAXIMA = timedelta(days=7)
# Trivy informa nanosegundos y "Z"; fromisoformat de Python 3.10 no acepta ninguno de los dos.
_FECHA = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})")


def _json(texto: str | None) -> dict:
    if not texto:
        return {}
    try:
        datos = json.loads(texto)
    except json.JSONDecodeError:
        return {}
    return datos if isinstance(datos, dict) else {}


def fecha_base_trivy(salida: str | None) -> str:
    base = _json(salida).get("VulnerabilityDB")
    return str(base.get("UpdatedAt", "")) if isinstance(base, dict) else ""


def fecha_base_grype(salida: str | None) -> str:
    return str(_json(salida).get("built", ""))


def consultar_bases(entorno: EntornoHerramientas) -> dict[str, str]:
    return {
        "trivy": fecha_base_trivy(ejecutar_breve(["trivy", "version", "--format", "json"], entorno)),
        "grype": fecha_base_grype(ejecutar_breve(["grype", "db", "status", "-o", "json"], entorno)),
    }


def _parsear_fecha(texto: str) -> datetime | None:
    coincidencia = _FECHA.match(texto)
    if not coincidencia:
        return None
    return datetime.strptime(" ".join(coincidencia.groups()), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


def avisos_bases(bases: dict[str, str], momento: datetime) -> list[str]:
    avisos = []
    for nombre, texto in bases.items():
        fecha = _parsear_fecha(texto) if texto else None
        if fecha is None:
            avisos.append(f"No se pudo leer la fecha de la base de {nombre}: puede que la herramienta la haya bajado durante el escaneo.")
        elif momento - fecha > ANTIGUEDAD_MAXIMA:
            dias = (momento - fecha).days
            avisos.append(f"La base de {nombre} tiene {dias} días: corré actualizar_bases.sh o escaneá con -b.")
    return avisos
