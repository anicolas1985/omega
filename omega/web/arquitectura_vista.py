"""Pantalla Arquitectura de un repositorio: diagramas de la última evaluación y arquitectura validada por SAE."""
from __future__ import annotations

from .. import architecture, catalog, data, reporting
from ..errores import EntradaInvalida

CON_EVIDENCIA = ("succeeded", "partial")
HISTORIAL = 10


def evaluaciones(repo_id: str) -> list[dict]:
    """Evaluaciones del repositorio que dejaron evidencia, de la más nueva a la más vieja."""
    salida = []
    for ev in data.list_evaluations(repo_id):
        if ev["state"] not in CON_EVIDENCIA:
            continue
        detalle = data.get(ev["id"])
        if detalle and detalle["artifacts"]:
            salida.append({"id": ev["id"], "created": ev["created"], "branch": ev["branch"], "state": ev["state"],
                           "motores": sorted({a["motor"] for a in detalle["artifacts"]})})
        if len(salida) >= HISTORIAL:
            break
    return salida


def _elegir(lista: list[dict], eid: str | None) -> dict | None:
    """La evaluación pedida si está en la lista; si no se pide ninguna, la última."""
    if eid is None:
        return lista[0] if lista else None
    return next((x for x in lista if x["id"] == eid), None)


def vista(repo_id: str, eid: str | None = None) -> dict | None:
    linaje = catalog.lineage(repo_id)
    if not linaje:
        return None
    lista = evaluaciones(repo_id)
    actual = _elegir(lista, eid)
    if eid and actual is None:
        raise EntradaInvalida("La evaluación no pertenece a este repositorio o no tiene evidencia")
    pendiente = None
    if actual:
        try:
            pendiente = architecture.preview(repo_id, actual["id"])
        except ValueError:
            pendiente = None
    return {"repositorio": linaje,
            "rama_productiva": catalog.production_branches().get(repo_id),
            "evaluacion": actual, "evaluaciones": lista,
            "arquitectura": architecture.get(repo_id),
            "cambios_detectados": pendiente}


def diagramas(repo_id: str, eid: str | None = None) -> bytes | None:
    """Fragmento HTML de los cuatro diagramas de la evaluación elegida; None si no hay evidencia."""
    actual = _elegir(evaluaciones(repo_id), eid)
    if actual is None:
        return None
    from . import report
    item = reporting.report(actual["id"], "tecnico")
    if item is None:
        return None
    return report.diagramas(item).encode()
