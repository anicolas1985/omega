"""schemathesis (openapi, especificación v1 §7) contra la app levantada en el pod DAST, sellado y sin red externa.

Usa la especificación OpenAPI del repositorio y solo la URL local de la app (--url): los «servers» de la
especificación no se usan. Sin especificación, queda «skipped». De cada falla guarda la operación y el código
del chequeo (ST101, ...), nunca el cuerpo de la respuesta.
"""
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import openapi

ST = Path("/opt/schemathesis/bin/st")
GRAVES = {"ST101"}  # Error del servidor (5xx).
TITULO = re.compile(r"^- (ST\d{3}) (.+)$", re.MULTILINE)


def hallazgos_junit(xml: str, spec: str) -> list[dict]:
    hallazgos = []
    for caso in ET.fromstring(xml).iter("testcase"):
        falla = caso.find("failure")
        if falla is None:
            continue
        operacion = (caso.get("name") or "")[:200]
        titulos = dict(TITULO.findall(falla.text or ""))
        for codigo in [c.strip() for c in (falla.get("message") or "").split(",") if c.strip()][:20]:
            hallazgos.append(dict(rule="schemathesis/" + codigo[:20],
                                  message=(operacion + " · " + titulos.get(codigo, "chequeo fallido"))[:300],
                                  severity="media" if codigo in GRAVES else "baja", path=spec, line=0,
                                  operation=operacion))
    return hallazgos


def correr(repo: Path, base: str, temporal: Path) -> dict:
    specs = openapi.especificaciones(repo)
    if not specs:
        return {"skipped": openapi.SIN_SPEC, "findings": []}
    spec = specs[0]
    reporte = temporal / "schemathesis.xml"
    try:
        subprocess.run([str(ST), "run", str(spec), "--url", base, "--max-examples", "25", "--no-color",
                        "--report", "junit", "--report-junit-path", str(reporte)],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=600, check=False)
    except subprocess.TimeoutExpired:
        return {"error": "schemathesis superó 10 minutos", "findings": []}
    if not reporte.is_file():
        return {"error": "schemathesis no generó reporte", "findings": []}
    relativa = str(spec.relative_to(repo))
    return {"spec": relativa, "findings": hallazgos_junit(reporte.read_text(encoding="utf-8"), relativa)}
