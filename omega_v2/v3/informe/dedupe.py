from __future__ import annotations

import hashlib
from dataclasses import replace

from .modelo import SEVERIDADES, Hallazgo


def clave(h: Hallazgo) -> tuple:
    """Cuándo dos hallazgos son el mismo.

    SCA: misma vulnerabilidad en el mismo paquete y versión, aunque la reporten
    Trivy, Grype y OSV con archivos distintos (lockfile, SBOM, carpeta).
    Secretos: mismo archivo y línea, sin importar qué herramienta lo vio.
    El resto: misma regla de la misma herramienta en el mismo lugar.
    """
    if h.tipo == "sca":
        return ("sca", h.cve or h.regla, h.paquete.lower(), h.version)
    if h.tipo == "secreto":
        return ("secreto", h.archivo, h.linea)
    return (h.tipo, h.herramientas[0], h.regla, h.archivo, h.linea)


def huella(h: Hallazgo) -> str:
    texto = "|".join(str(parte) for parte in clave(h))
    return hashlib.sha256(texto.encode()).hexdigest()[:32]


def _tiene_descripcion(h: Hallazgo) -> bool:
    return h.titulo not in (h.regla, h.cve)


def _fusionar(base: Hallazgo, otro: Hallazgo) -> Hallazgo:
    peor = min(base.severidad, otro.severidad, key=SEVERIDADES.index)
    return replace(
        base,
        severidad=peor,
        titulo=base.titulo if _tiene_descripcion(base) or not _tiene_descripcion(otro) else otro.titulo,
        herramientas=tuple(sorted(set(base.herramientas) | set(otro.herramientas))),
        version_corregida=base.version_corregida or otro.version_corregida,
        archivo=base.archivo or otro.archivo,
        cve=base.cve or otro.cve,
    )


def deduplicar(hallazgos: list[Hallazgo]) -> list[Hallazgo]:
    unicos: dict[tuple, Hallazgo] = {}
    for h in hallazgos:
        k = clave(h)
        unicos[k] = _fusionar(unicos[k], h) if k in unicos else h
    # Cada herramienta nombra distinto (GHSA, PYSEC, CVE): si hay CVE, ese es el identificador visible.
    return [replace(h, regla=h.cve) if h.tipo == "sca" and h.cve else h for h in unicos.values()]
