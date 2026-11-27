"""Últimas líneas del registro de un motor que falló, listas para mostrar.

El registro sale de un contenedor que corrió código ajeno sobre un repositorio ajeno: se trata como no confiable.
Se quitan los caracteres de control, se tapa todo lo que puede ser un secreto y se acota el tamaño.
"""
from __future__ import annotations

import re

LINEAS = 25
LARGO_LINEA = 300
LARGO_TOTAL = 3000
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def limpiar(texto: str) -> str:
    from .web.informe.estructura import tapar
    texto = _CONTROL.sub("", _ANSI.sub("", str(texto or "")))
    lineas = [tapar(linea.rstrip(), True)[:LARGO_LINEA] for linea in texto.splitlines() if linea.strip()]
    salida = "\n".join(lineas[-LINEAS:])
    return salida[-LARGO_TOTAL:]
