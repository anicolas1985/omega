from __future__ import annotations

from pathlib import Path

from .errores import ArchivoDemasiadoGrande


def leer_texto(ruta: Path, limite: int) -> str:
    tamano = ruta.stat().st_size
    if tamano > limite:
        raise ArchivoDemasiadoGrande(f"{ruta} pesa {tamano} bytes (límite {limite})")
    return ruta.read_text(encoding="utf-8", errors="replace")
