from __future__ import annotations

from dataclasses import replace
from typing import Iterable, Mapping

from .dedupe import huella
from .modelo import PRIORIDADES, SEVERIDADES, Hallazgo

UMBRAL_EPSS = 0.10
NIVELES = ("Crítico", "Alto", "Medio", "Bajo")

REGLAS_PRIORIDAD = (
    ("P0", "Está en el catálogo KEV de CISA (explotada activamente), sin importar su severidad"),
    ("P1", "EPSS de 10 % o más, o secreto expuesto"),
    ("P2", "Severidad crítica o alta"),
    ("P3", "Severidad media"),
    ("P4", "Severidad baja o informativa"),
)
REGLAS_NIVEL = (
    ("Crítico", "Al menos una vulnerabilidad explotada activamente (P0)"),
    ("Alto", "Sin P0, pero con un secreto expuesto, alta probabilidad de explotación (P1) o algún hallazgo de severidad crítica"),
    ("Medio", "Hallazgos de severidad alta o media"),
    ("Bajo", "Solo hallazgos bajos, o ninguno"),
)


def calcular_prioridad(h: Hallazgo, kev: frozenset[str], epss: Mapping[str, float]) -> Hallazgo:
    en_kev = bool(h.cve) and h.cve in kev
    puntaje = epss.get(h.cve) if h.cve else None
    if en_kev:
        prioridad = "P0"
    elif h.tipo == "secreto" or (puntaje is not None and puntaje >= UMBRAL_EPSS):
        prioridad = "P1"
    elif h.severidad in ("critica", "alta"):
        prioridad = "P2"
    elif h.severidad == "media":
        prioridad = "P3"
    else:
        prioridad = "P4"
    return replace(h, prioridad=prioridad, en_kev=en_kev, epss=puntaje)


def priorizar(hallazgos: Iterable[Hallazgo], kev: frozenset[str], epss: Mapping[str, float]) -> list[Hallazgo]:
    return sorted((calcular_prioridad(h, kev, epss) for h in hallazgos), key=orden)


def orden(h: Hallazgo) -> tuple:
    prioridad = PRIORIDADES.index(h.prioridad) if h.prioridad else len(PRIORIDADES)
    return (prioridad, SEVERIDADES.index(h.severidad), -(h.epss or 0.0), h.tipo, h.archivo, h.linea, h.regla)


def marcar_nuevos(hallazgos: list[Hallazgo], huellas_previas: set[str] | None) -> list[Hallazgo]:
    """Sin escaneo anterior, todo es nuevo."""
    if huellas_previas is None:
        return [replace(h, nuevo=True) for h in hallazgos]
    return [replace(h, nuevo=huella(h) not in huellas_previas) for h in hallazgos]


def contar_por_prioridad(hallazgos: Iterable[Hallazgo]) -> dict[str, int]:
    conteo = dict.fromkeys(PRIORIDADES, 0)
    for h in hallazgos:
        if h.prioridad not in conteo:
            raise ValueError(f"hallazgo sin priorizar: {h.regla}")
        conteo[h.prioridad] += 1
    return conteo


def contar_tipo_por_columna(hallazgos: Iterable[Hallazgo], columna: str, valores: tuple[str, ...]) -> dict[str, dict[str, int]]:
    """Matriz tipo de hallazgo × prioridad o × severidad, para las tablas de resumen."""
    matriz: dict[str, dict[str, int]] = {}
    for h in hallazgos:
        fila = matriz.setdefault(h.tipo, dict.fromkeys(valores, 0))
        fila[getattr(h, columna)] += 1
    return matriz


def nivel_riesgo(hallazgos: list[Hallazgo]) -> str:
    if any(h.prioridad == "P0" for h in hallazgos):
        return "Crítico"
    if any(h.prioridad == "P1" or h.severidad == "critica" for h in hallazgos):
        return "Alto"
    if any(h.severidad in ("alta", "media") for h in hallazgos):
        return "Medio"
    return "Bajo"


def explicar_nivel(hallazgos: list[Hallazgo]) -> str:
    kev = sum(h.prioridad == "P0" for h in hallazgos)
    secretos = sum(h.tipo == "secreto" for h in hallazgos)
    epss = sum(h.prioridad == "P1" and h.tipo != "secreto" for h in hallazgos)
    criticas = sum(h.severidad == "critica" for h in hallazgos)
    altas_medias = sum(h.severidad in ("alta", "media") for h in hallazgos)
    partes = [
        f"{kev} explotada(s) activamente (KEV)" if kev else "",
        f"{secretos} secreto(s) expuesto(s)" if secretos else "",
        f"{epss} con EPSS ≥ 10 %" if epss else "",
        f"{criticas} de severidad crítica" if criticas else "",
    ]
    partes = [p for p in partes if p]
    if partes:
        return "; ".join(partes)
    if altas_medias:
        return f"{altas_medias} de severidad alta o media"
    return "Sin hallazgos relevantes"
