"""Resumen de datos sensibles de un escaneo, para la web: qué datos aparecen, dónde y hacia qué terceros.

Junta tres fuentes que ya produce el escaneo:
  - los hallazgos de las reglas propias de datos (Semgrep), de privacidad (Bearer) y de secretos;
  - el reporte de flujo de datos de Bearer: tipos de dato detectados y servicios de terceros.
"""
from __future__ import annotations

from collections import defaultdict

from .modelo import Hallazgo

DATO_POR_REGLA = {
    "pan-hardcodeado": "Tarjeta", "cbu-hardcodeado": "Cuenta bancaria (CBU)", "log-dato-sensible": "Dato sensible en un log",
    "log-request-completo": "Pedido completo en un log", "token-en-url": "Token en una URL",
}
TIPOS_INCLUIDOS = ("datos", "privacidad", "secreto")
ORDEN_PRIORIDAD = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4, "": 5}


def tipo_de_dato(h: Hallazgo) -> str:
    if h.tipo == "secreto":
        return "Secreto o clave"
    sufijo = h.regla.rsplit(".", 1)[-1]
    if sufijo in DATO_POR_REGLA:
        return DATO_POR_REGLA[sufijo]
    return "Dato personal" if h.tipo == "privacidad" else "Dato sensible"


def _lista(valor) -> list:
    return valor if isinstance(valor, list) else []


def _ubicaciones(elemento: dict) -> list[str]:
    lugares = []
    for detector in _lista(elemento.get("detectors")) or [elemento]:
        if not isinstance(detector, dict):
            continue
        for lugar in _lista(detector.get("locations")):
            if isinstance(lugar, dict) and lugar.get("filename"):
                linea = lugar.get("line_number")
                lugares.append(f"{lugar['filename']}:{linea}" if linea else str(lugar["filename"]))
    return lugares


def resumir(hallazgos: list[Hallazgo], dataflow: object) -> dict:
    lugares = [{"dato": tipo_de_dato(h), "titulo": h.titulo, "archivo": h.archivo, "linea": h.linea,
                "prioridad": h.prioridad, "herramientas": list(h.herramientas)}
               for h in hallazgos if h.tipo in TIPOS_INCLUIDOS]
    lugares.sort(key=lambda l: (ORDEN_PRIORIDAD.get(l["prioridad"], 5), l["dato"], l["archivo"], l["linea"]))
    por_dato: dict[str, dict] = defaultdict(lambda: {"cantidad": 0, "peor": ""})
    for lugar in lugares:
        resumen = por_dato[lugar["dato"]]
        resumen["cantidad"] += 1
        if not resumen["peor"] or ORDEN_PRIORIDAD.get(lugar["prioridad"], 5) < ORDEN_PRIORIDAD.get(resumen["peor"], 5):
            resumen["peor"] = lugar["prioridad"]

    flujo = dataflow if isinstance(dataflow, dict) else {}
    tipos_flujo = [{"nombre": str(t.get("name")), "lugares": len(_ubicaciones(t))}
                   for t in _lista(flujo.get("data_types")) if isinstance(t, dict) and t.get("name")]
    terceros = [{"nombre": str(c.get("name")), "tipo": str(c.get("type") or c.get("sub_type") or ""),
                 "lugares": _ubicaciones(c)[:20]}
                for c in _lista(flujo.get("components")) if isinstance(c, dict) and c.get("name")]
    return {
        "por_dato": [{"dato": d, **v} for d, v in sorted(por_dato.items(), key=lambda kv: (ORDEN_PRIORIDAD.get(kv[1]["peor"], 5), -kv[1]["cantidad"]))],
        "lugares": lugares[:500], "total_lugares": len(lugares),
        "tipos_flujo": sorted(tipos_flujo, key=lambda t: -t["lugares"]), "terceros": terceros,
        "hay_flujo": bool(flujo),
    }
