"""Omega: la versión sale del archivo VERSION (en el repo y en la imagen), única fuente de verdad."""
from pathlib import Path


def _leer_version() -> str:
    try:
        return (Path(__file__).resolve().parent.parent / "VERSION").read_text(encoding="utf-8").strip() or "0.0.0"
    except OSError:
        return "0.0.0"


__version__ = _leer_version()
