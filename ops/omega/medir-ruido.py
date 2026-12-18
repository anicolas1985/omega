"""Mide cuántos hallazgos de evaluaciones recientes caerían en el descarte por contexto de ruta y alcance.

Solo lectura y solo conteos: no imprime rutas, código ni valores. Pensado para correr dentro del pod del
Core, así no sale nada del clúster:

    kubectl --context ${KUBE_CONTEXT:-$(kubectl config current-context)} -n omega-system exec -i deploy/omega-v2-core -- \
        python3 - < ops/omega/medir-ruido.py

Salida: JSON con totales por motor, por categoría de ruta y por regla (solo ids de regla).
"""
import json
import re
from collections import Counter

from omega import analisis, data

LIMITE = 20

# Rutas que no se despliegan o no son código de producción.
PRUEBAS = re.compile(r"(^|/)(tests?|__tests__|spec|specs|fixtures?|mocks?)/|"
                     r"\.(spec|test)\.[jt]sx?$|_test\.(py|go)$|(^|/)test_[^/]*\.py$")
GENERADO = re.compile(r"(^|/)(generated|gen|dist|build|target|node_modules|vendor)/|\.generated\.|\.min\.js$")
DOCUMENTACION = re.compile(r"(^|/)(docs?|examples?)/|\.md$")


def categoria(ruta: str) -> str:
    ruta = (ruta or "").replace("\\", "/")
    if PRUEBAS.search(ruta):
        return "pruebas"
    if GENERADO.search(ruta):
        return "generado_o_dependencias"
    if DOCUMENTACION.search(ruta):
        return "documentacion_o_ejemplos"
    return "produccion"


MOTORES_SCA = {"trivy", "trivy-fs", "osv", "grype"}


def clave_sca(f: dict) -> tuple | None:
    """Identidad de una dependencia vulnerable sin el motor: CVE, paquete y versión.

    Devuelve None si el hallazgo no trae paquete (no se puede deduplicar con seguridad).
    """
    if not f.get("package"):
        return None
    return (str(f.get("rule") or ""), str(f.get("package")), str(f.get("installed") or ""))


def evaluaciones_recientes(limite: int = 10) -> list[str]:
    with data.connect() as con:
        filas = con.execute(
            "SELECT id FROM evaluations WHERE state='succeeded' ORDER BY created DESC LIMIT ?", (limite,)).fetchall()
    return [f["id"] for f in filas]


def main() -> None:
    totales = Counter()
    por_motor = Counter()
    por_categoria = Counter()
    por_regla = Counter()
    evaluaciones = evaluaciones_recientes()
    sin_analisis = 0
    sca_por_evaluacion = 0          # SCA tal como llega: un hallazgo por motor
    sca_unicos_por_evaluacion = 0   # SCA deduplicado por CVE, paquete y versión, dentro de cada evaluación
    sca_unicos_global = set()       # SCA deduplicado entre evaluaciones
    sca_sin_paquete = 0
    for eid in evaluaciones:
        resultado = analisis.analyze(eid, enrich=False)
        if not resultado:
            sin_analisis += 1
            continue
        vistos_en_eval = set()
        for f in resultado.get("findings", []):
            cat = categoria(f.get("path"))
            totales["hallazgos"] += 1
            por_motor[f.get("engine") or "?"] += 1
            por_categoria[cat] += 1
            por_regla[(f.get("engine") or "?") + ":" + str(f.get("rule") or "?")] += 1
            if f.get("engine") in MOTORES_SCA:
                sca_por_evaluacion += 1
                clave = clave_sca(f)
                if clave is None:
                    sca_sin_paquete += 1
                    clave = ("sin-paquete", f.get("engine"), str(f.get("path")), str(f.get("rule")))
                vistos_en_eval.add(clave)
                sca_unicos_global.add((eid,) + clave)
        sca_unicos_por_evaluacion += len(vistos_en_eval)
    descartables = por_categoria["pruebas"] + por_categoria["generado_o_dependencias"]
    print(json.dumps({
        "evaluaciones_analizadas": len(evaluaciones) - sin_analisis,
        "evaluaciones_sin_analisis": sin_analisis,
        "hallazgos_totales": totales["hallazgos"],
        "por_motor": dict(por_motor),
        "por_categoria_de_ruta": dict(por_categoria),
        "caerian_con_descarte_por_ruta": descartables,
        "porcentaje_descartable": round(100 * descartables / totales["hallazgos"], 1) if totales["hallazgos"] else 0,
        "sca": {
            "hallazgos_por_motor": sca_por_evaluacion,
            "unicos_por_evaluacion_cve_paquete_version": sca_unicos_por_evaluacion,
            "sin_paquete_no_deduplicables": sca_sin_paquete,
            "reduccion_pct": round(100 * (1 - sca_unicos_por_evaluacion / sca_por_evaluacion), 1)
                              if sca_por_evaluacion else 0,
        },
        "reglas_mas_frecuentes": por_regla.most_common(LIMITE),
    }, ensure_ascii=False, indent=2))


main()
