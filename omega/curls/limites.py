"""Límites duros de las pruebas curl (sección 8 de docs/curls-adhoc-diseno.md)."""
from __future__ import annotations

KIB = 1024

MAX_TEXTO_CURL = 16 * KIB
MAX_COMANDOS = 10
MAX_CABECERAS = 64
MAX_CABECERAS_BYTES = 8 * KIB
MAX_CUERPO_ENVIADO = 256 * KIB
MAX_CUERPO_RECIBIDO = 1024 * KIB
MAX_CABECERAS_RECIBIDAS = 64 * KIB

REDIRECCIONES_DEFECTO = 5
REDIRECCIONES_MAX = 10
CONEXION_DEFECTO_S = 5
CONEXION_MAX_S = 10
PASO_DEFECTO_S = 10
PASO_MAX_S = 10  # especificación v1 §6: tope de 10 s por pedido
PRUEBA_MAX_S = 120
