"""Formato de los marcadores `${nombre}` y `${SECRETO:alias}` de los curls (una sola definición para todo el paquete).

El alias de un secreto es exactamente el de la bóveda (`omega.boveda.ALIAS`): un alias válido allá sirve acá. El nombre de una
variable común es `[a-z][a-z0-9_]{0,31}`. Todo `${` que no sea un marcador de estos se rechaza al analizar o guardar la
prueba, para que un texto mal escrito nunca viaje literal al servidor remoto.
"""
from __future__ import annotations

import re

from ..boveda import ALIAS

NOMBRE_VARIABLE = r"[a-z][a-z0-9_]{0,31}"
ALIAS_SECRETO = ALIAS.pattern

RE_MARCA = re.compile(rf"\$\{{(?:SECRETO:(?P<secreto>{ALIAS_SECRETO})|(?P<variable>{NOMBRE_VARIABLE}))\}}")
_APERTURA = re.compile(r"\$\{")


def invalidos(texto: str) -> list[str]:
    """Fragmentos `${...}` del texto que no son un marcador válido (para avisar con claridad)."""
    malos = []
    for m in _APERTURA.finditer(texto):
        if not RE_MARCA.match(texto, m.start()):
            cierre = texto.find("}", m.end())
            fin = cierre + 1 if 0 <= cierre - m.start() < 60 else min(len(texto), m.start() + 40)
            malos.append(texto[m.start():fin])
    return malos


MENSAJE = ("Marcador no válido: {malo}. Usá ${{SECRETO:alias}} con un alias de la bóveda "
           "(minúsculas, números, punto, guion o guion bajo, de 2 a 63) o ${{nombre}} con una variable [a-z][a-z0-9_]{{0,31}}.")
