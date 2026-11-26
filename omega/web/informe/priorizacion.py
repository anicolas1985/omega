from __future__ import annotations

from typing import Iterable

from .modelo import Hallazgo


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
