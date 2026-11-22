"""Traducción de los carriles actuales al contrato del DAG OMEGA v2.

No invoca Docker ni reemplaza el pipeline vigente: solo conecta planificación
de herramientas con motor, artefactos y dependencias declaradas.
"""
from __future__ import annotations

from collections.abc import Iterable

from .planificador_v2 import Plan, Tarea

# Carril -> (motor/imagen, identificador del artefacto validado).
# Una misma imagen puede servir a diferentes tareas.
PERFILES = {
    "grype": ("grype", "grype-json"),
    "osv": ("osv", "osv-json"),
    "trivy-fs": ("trivy", "trivy-fs-json"),
    "checkov": ("checkov", "checkov-sarif"),
    "semgrep": ("semgrep", "semgrep-sarif"),
    "semgrep-datos": ("semgrep", "semgrep-datos-sarif"),
    "presidio-pii": ("presidio", "presidio-json"),
    "bearer": ("bearer", "bearer-json"),
    "scorecard": ("scorecard", "scorecard-json"),
    "zizmor": ("zizmor", "zizmor-sarif"),
    "guarddog": ("guarddog", "guarddog-json"),
}

BASES = {"grype": ("grype-db",), "osv": ("osv-db",)}


def crear_plan_desde_carriles(carriles: Iterable[str], grupos: frozenset[str]) -> Plan:
    """Crea el plan v2 para nombres generados por carriles.planificar().

    El adaptador futuro de cdxgen debe producir SBOM/CBOM validado e implementar
    su fallback combinado/separado. Bearer/Dataflow comparten caché mutable.
    """
    nombres = list(carriles)
    if len(set(nombres)) != len(nombres):
        raise ValueError("carriles duplicados")
    if "sca" in grupos and "cdxgen" not in nombres:
        raise ValueError("SCA requiere planificar cdxgen para producir SBOM")
    desconocidos = set(nombres) - set(PERFILES) - {"cdxgen"}
    if desconocidos:
        raise ValueError(f"carriles sin adaptador v2: {', '.join(sorted(desconocidos))}")

    tareas = []
    if "cdxgen" in nombres:
        salidas = ("sbom", "cbom") if "cbom" in grupos else ("sbom",)
        tareas.append(Tarea("cdxgen", "cdxgen", produce=salidas, prioridad=100))
    for nombre in nombres:
        if nombre == "cdxgen":
            continue
        motor, salida = PERFILES[nombre]
        tareas.append(Tarea(
            nombre, motor, produce=(salida,),
            exclusivo=("bearer-rules",) if nombre == "bearer" else (),
            bases=BASES.get(nombre, ()),
        ))
    if "sca" in grupos:
        tareas.append(Tarea(
            "trivy-sca", "trivy", consume=("sbom",),
            produce=("trivy-sca-json",), bases=("trivy-db",),
        ))
    if "bearer" in nombres:
        tareas.append(Tarea(
            "bearer-dataflow", "bearer", despues=("bearer",),
            exclusivo=("bearer-rules",), produce=("bearer-dataflow-json",),
        ))
    return Plan(tareas)
