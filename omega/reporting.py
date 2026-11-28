"""Normalización exacta de evidencia y reportes técnicos NO aprobados."""
from __future__ import annotations

from collections import Counter
import base64
from pathlib import Path
import hashlib
import html
import json
import re
from datetime import datetime, timezone

from . import catalog, data, engines, excepciones, source_map

FILTER_SCRIPT = Path(__file__).with_name("findings-filter.js").read_text(encoding="utf-8")
FILTER_HASH = base64.b64encode(hashlib.sha256(FILTER_SCRIPT.encode()).digest()).decode()
REPORT_STYLE = Path(__file__).with_name("report.css").read_text(encoding="utf-8")
REPORT_STYLE_HASH = base64.b64encode(hashlib.sha256(REPORT_STYLE.encode()).digest()).decode()

TITLES = {"ejecutivo": "Informe Ejecutivo", "tecnico": "Evaluación Técnica",
          "remediacion": "Plan de Remediación"}



from .analisis import *  # noqa: F401,F403  (re-exporta el análisis para los llamadores existentes)
from .analisis import (_controles_fallidos, _fragmentos, _identidad_estable, add_finding, analyze,
    huella_de, previous_ids, prioritize, risk_level, risk_reason, tool_versions, SEV_ORDER,
    PRIORITY_RULES, RISK_RULES, PRIORITIES, CVE_RE, SEVERITIES)


def report(eid: str, kind: str) -> dict | None:
    if kind not in {"ejecutivo", "tecnico", "remediacion"}:
        raise ValueError("Tipo de informe inválido")
    base = analyze(eid)
    if base is None:
        return None
    result = {"report_type": kind, "approval": "borrador_no_aprobado",
              "generated_at": datetime.now(timezone.utc).isoformat(), **base}
    if kind == "tecnico":
        try:
            result["source_inventory"] = source_map.inventory(eid)
        except (OSError, ValueError):
            result["source_inventory"] = None
        result["fragmentos"] = _fragmentos(eid, result.get("findings") or [])
    if kind == "ejecutivo":
        result["summary"] = {
            "evaluaciones": 1, "hallazgos_observados": base["findings_count"],
            "componentes_inventariados": base["components_count"],
            "motores_con_evidencia": len(base["engines"]),
            "motores_no_evaluados": base["not_evaluated"],
            "mensaje": "Resultado técnico sujeto a revisión SAE; no constituye aceptación de riesgo."}
        result.pop("findings")
    elif kind == "remediacion":
        result["actions"] = [
            {"finding_id": f["id"], "rule": f["rule"], "location": f["path"],
             "line": f["line"], "severity": f["severity"],
             "treatment": "Analizar, confirmar aplicabilidad y definir remediación con responsable."}
            for f in base["findings"]
        ]
        result.pop("findings")
    return result


def as_html(item: dict) -> bytes:
    esc = lambda x: html.escape(str(x), quote=True)
    typ = TITLES.get(item["report_type"], "Informe")
    context = item.get("context") or {}
    context_str = " / ".join(str(context.get(x) or "Sin asignar")
                             for x in ("institution", "product", "component", "repository"))
    parts = [
        "<!doctype html><html lang='es-AR'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>OMEGA · " + esc(typ) + "</title>",
        "<style>" + REPORT_STYLE + "</style></head><body>",
        "<h1>OMEGA | " + esc(typ) + "</h1>",
        "<p class='status'><strong>" + esc(approval_banner(item)) + "</strong> · " + esc(item["id"]) + "</p>",
        "<p>" + esc(context_str if context else item.get("source_name") or "Fuente sin identificar") + "</p>",
        "<p>Rama declarada: " + esc(item.get("branch") or "Sin registrar") + "</p>",
        "<p>Evaluación: " + esc(item["created"]) + " · Estado: " + esc(item["state"]) + "</p>",
        "<p>Hallazgos únicos: " + esc(item["findings_count"]) + " · Componentes SBOM: " +
        esc(item["components_count"]) + "</p>",
        "<p>Motores con evidencia: " + esc(", ".join(item["engines"]) or "ninguno") + "</p>",
        "<p>Motores sin evidencia: " + esc(", ".join(item["not_evaluated"]) or "ninguno") + "</p>",
    ]
    rows = item.get("findings") or item.get("actions") or []
    if item["report_type"] == "tecnico":
        parts.append("<h2>Resumen de la evaluación</h2><p>Riesgo técnico: <strong>" +
                     esc(item.get("risk_level") or "Sin dato") + "</strong> · " +
                     esc(item.get("risk_reason") or "") + "</p>")
        findings = item.get("findings", [])
        capabilities = sorted({f["capability"] for f in findings})
        for title, field, levels in (("Tipo de hallazgo por prioridad", "priority", PRIORITIES),
                                     ("Tipo de hallazgo por criticidad", "severity", tuple(SEV_ORDER))):
            parts.append("<h3>" + title + "</h3>")
            if not capabilities:
                parts.append("<p>Sin hallazgos registrados en la evidencia disponible.</p>")
                continue
            counts = Counter((f["capability"], f.get(field)) for f in findings)
            parts.append("<table><thead><tr><th>Capacidad</th>" +
                         "".join("<th>"+esc(v)+"</th>" for v in levels)+"</tr></thead><tbody>")
            for cap in capabilities:
                parts.append("<tr><th>"+esc(cap)+"</th>"+"".join("<td>"+str(counts[cap,v])+"</td>" for v in levels)+"</tr>")
            parts.append("</tbody></table>")
        if findings:
            parts.append("<h2>Lo primero a atender</h2><ol>")
            for f in findings[:25]:
                parts.append("<li><strong>"+esc(f["priority"])+" · "+esc(f["rule"])+"</strong> · "+
                             esc(f["path"])+" · "+esc(f["engine"])+"</li>")
            parts.append("</ol>")
        parts.append("<h2>Cobertura por capacidad</h2><ul>")
        for cap, details in item.get("coverage", {}).items():
            parts.append("<li>"+esc(cap)+" · "+esc(details["estado"].replace("_"," "))+"</li>")
        parts.append("</ul>")
    if rows and item["report_type"] == "tecnico":
        parts.append("<h2>Hallazgos por prioridad</h2>")
        parts.append('<form id="report-filters"><label>Buscar <input name="query" type="search" placeholder="Regla, archivo o descripción"></label> <label>Prioridad <select name="priority"></select></label> <label>Severidad <select name="severity"></select></label> <label>Motor <select name="engine"></select></label> <button type="button" name="prev">Anterior</button> <button type="button" name="next">Siguiente</button> <output aria-live="polite"></output></form>')
        for priority in dict.fromkeys(f.get("priority","") for f in rows):
            group = [f for f in rows if f.get("priority","") == priority]
            parts.append("<details class='finding-group'><summary>"+esc(priority)+" · "+str(len(group))+" hallazgos</summary><ul>")
            for f in group:
                attrs=" ".join("data-"+key+"='"+esc(f.get(key,""))+"'" for key in ("priority","severity","engine"))
                parts.append("<li "+attrs+"><strong>"+esc(f.get("rule",""))+"</strong> · "+esc(f.get("severity",""))+
                             " · "+esc(f.get("engine",""))+"<br>"+esc(f.get("path",""))+
                             (":"+esc(f["line"]) if f.get("line") else "")+"<p>"+esc(f.get("message",""))+"</p>")
                if f.get("remediation"):
                    parts.append("<p>Remediación: "+esc(f["remediation"])+"</p>")
                parts.append("</li>")
            parts.append("</ul></details>")
    elif rows:
        parts.append("<h2>Hallazgos y acciones</h2><table><thead><tr>"
                     "<th>Regla</th><th>Severidad</th><th>Ubicación</th><th>Acción</th></tr></thead><tbody>")
        for f in rows:
            parts.append("<tr><td>"+esc(f.get("rule",""))+"</td><td>"+esc(f.get("severity",""))
                         +"</td><td>"+esc(f.get("path",f.get("location","")))+":"+
                         esc(f.get("line") or "")+"</td><td>"+
                         esc(f.get("message",f.get("treatment","Validación pendiente")))+"</td></tr>")
        parts.append("</tbody></table>")
    if "source_inventory" in item:
        inventory = item["source_inventory"]
        parts.append("<h2>Partes del repositorio y endpoints</h2>")
        if inventory is None:
            parts.append("<p>Fuente de esta evaluación no disponible.</p>")
        else:
            parts.append("<nav aria-label='Vistas del repositorio'><a href='#partes'>Partes</a> · <a href='#actualizar'>Actualizaciones</a> · <a href='#flujos'>Flujos de datos</a> · <a href='#contrato'>Endpoints</a></nav><h3 id='partes'>Partes y servicios</h3>")
            parts.append("<p>Clasificación inferida de manifiestos y rutas del código. El despliegue efectivo requiere validación.</p><ul class='part-map'>")
            for part in inventory["parts"]:
                scope = "Producción inferida" if part["produccion"] else "Desarrollo y pruebas inferidos"
                parts.append("<li>"+esc(part["nombre"])+" · "+esc(part["carpeta"] or "/")+" · "+scope+"</li>")
            parts.append("</ul>")
            endpoints = inventory["endpoints"]
            parts.append("<h3 id='contrato'>Contrato OpenAPI y rutas detectadas</h3>")
            if endpoints:
                parts.append("<table><thead><tr><th>Método</th><th>Ruta</th><th>Origen</th><th>Ubicación</th></tr></thead><tbody>")
                for ep in endpoints:
                    location = ep["archivo"] + (":"+str(ep["linea"]) if ep["linea"] else "")
                    parts.append("<tr>"+"".join("<td>"+esc(val)+"</td>" for val in
                                 (ep["metodo"],ep["ruta"],ep["origen"],location))+"</tr>")
                parts.append("</tbody></table>")
            else:
                parts.append("<p>Sin rutas reconocidas por los patrones analizados.</p>")
            parts.append("<h3 id='flujos'>Cómo viajan los datos</h3><p>Destinos HTTP literales reconocidos en llamadas a requests, httpx y fetch. Los campos provienen de claves explícitas de la llamada.</p>")
            flows = inventory.get("destinations", [])
            if not flows:
                parts.append("<p>Sin destinos identificados en las llamadas compatibles.</p>")
            for flow in flows:
                parts.append("<p class='data-flow'><strong>"+esc(flow["file"])+":"+esc(flow["line"])+"</strong> → "+
                             esc(", ".join(flow["fields"]) or "Campos sin identificar")+" → <strong>"+
                             esc(flow["method"])+" "+esc(flow["host"])+"</strong></p>")
            sensitive_types = {"pan-hardcodeado":"Tarjeta","cbu-hardcodeado":"CBU",
                               "log-dato-sensible":"Dato sensible en log","log-request-completo":"Pedido registrado en log",
                               "token-en-url":"Token en URL"}
            parts.append("<h3>Ubicaciones con datos sensibles o secretos</h3><ul>")
            locations = 0
            for f in item.get("findings",[]):
                label = "Secreto" if f["capability"] == "Secretos" else sensitive_types.get(f["rule"].rsplit(".",1)[-1])
                if label:
                    parts.append("<li>"+esc(label)+" · "+esc(f["path"])+":"+esc(f.get("line") or "—")+" · "+esc(f["engine"])+"</li>")
                    locations += 1
            if not locations:
                parts.append("<li>Sin ubicaciones informadas por las reglas disponibles.</li>")
            parts.append("</ul>")
            parts.append("<h3>Higiene del repositorio</h3><ul>")
            for path, check, observed in inventory.get("hygiene", []):
                parts.append("<li>"+esc(path)+" · "+esc(check)+" · "+esc(observed)+"</li>")
            parts.append("</ul><h3>Archivos de claves y certificados</h3><p>Inventario por extensión. El contenido permanece en el repositorio.</p><ul>")
            for path in inventory.get("crypto_files", []):
                parts.append("<li>"+esc(path)+"</li>")
            if not inventory.get("crypto_files"):
                parts.append("<li>Sin archivos con extensiones reconocidas.</li>")
            parts.append("</ul>")
            sca = [f for f in item.get("findings",[]) if f.get("package")]
            parts.append("<h3 id='actualizar'>Qué actualizar primero</h3>")
            if not sca:
                parts.append("<p>Sin hallazgos de dependencias en la evidencia disponible.</p>")
            if sca:
                parts.append("<table><thead><tr><th>Prioridad (P0–P4)</th><th>Dependencia</th><th>Instalada</th><th>Corrección informada</th></tr></thead><tbody>")
                for f in sca:
                    parts.append("<tr>"+"".join("<td>"+esc(v)+"</td>" for v in
                                 (f["priority"],f["package"],f["installed"],f["fixed"] or "Sin versión informada"))+"</tr>")
                parts.append("</tbody></table>")
            if inventory["skipped"]:
                parts.append("<p>Lectura parcial: "+esc(inventory["skipped"])+" archivos omitidos o incompletos.</p>")
    if item.get("tools"):
        parts.append("<h2>Herramientas y versiones</h2><table><thead><tr><th>Motor</th><th>Capacidades</th>"
                     "<th>Imagen (digest)</th><th>Estado</th><th>Bases</th></tr></thead><tbody>")
        for t in item["tools"]:
            parts.append("<tr><td>" + esc(t["label"]) + "</td><td>" + esc(", ".join(t["capabilities"])) + "</td><td>" +
                         esc(t["image"]) + "</td><td>" + esc(t["estado"]) + "</td><td>" + esc(t["bases"] or "—") + "</td></tr>")
        parts.append("</tbody></table>")
    parts.append("<h2>Limitaciones</h2><div class='warning'><ul>")
    for note in item["limitations"]:
        parts.append("<li>"+esc(note)+"</li>")
    parts.append("</ul></div>")
    record = item.get("approval_record")
    if record and record.get("state") in ("aprobado", "publicado"):
        parts.append("<h2>Registro editorial</h2><table><tbody>")
        for label, value in approval_rows(item):
            parts.append("<tr><th>" + esc(label) + "</th><td>" + esc(value) + "</td></tr>")
        parts.append("</tbody></table>")
    else:
        parts.append("<p>Documento de trabajo. No equivale a un informe aprobado o publicado por SAE.</p>")
    if rows and item["report_type"] == "tecnico":
        parts.append("<script>"+FILTER_SCRIPT+"</script>")
    parts.append("</body></html>")
    return "".join(parts).encode("utf-8")


def approval_banner(item: dict) -> str:
    record = item.get("approval_record")
    if not record:
        return "BORRADOR NO APROBADO"
    label = {"borrador": "BORRADOR VERSIONADO NO APROBADO", "en_revision": "EN REVISIÓN SAE",
             "aprobado": "APROBADO POR SAE · PENDIENTE DE PUBLICACIÓN",
             "rechazado": "RECHAZADO POR SAE", "publicado": "APROBADO Y PUBLICADO POR SAE"}
    text = label.get(record["state"], "ESTADO DESCONOCIDO") + " · versión " + str(record["version"])
    if not item.get("integrity_ok", True):
        text += " · HUELLA SHA-256 NO COINCIDE: NO USAR"
    return text


def approval_rows(item: dict) -> list[tuple[str, str]]:
    record = item["approval_record"]
    return [("Versión", str(record["version"])),
            ("Huella SHA-256 del contenido", record["sha256"]),
            ("Preparado por", f"{record['created_by']} · {record['created']}"),
            ("Enviado a revisión", f"{record.get('submitted_by') or '-'} · {record.get('submitted') or '-'}"),
            ("Decisión SAE", f"{record.get('reviewed_by') or '-'} · {record.get('reviewed') or '-'}"),
            ("Justificación", record.get("justification") or "-"),
            ("Publicado", f"{record.get('published_by') or '-'} · {record.get('published') or '-'}"),
            ("Resultado parcial", "sí" if record.get("partial") else "no")]


def as_pdf(item: dict) -> bytes:
    from . import pdf
    context = item.get("context") or {}
    blocks = [("h1", "OMEGA | " + {"ejecutivo": "Informe Ejecutivo", "tecnico": "Evaluación Técnica",
                                   "remediacion": "Plan de Remediación"}.get(item["report_type"], "Informe")),
              ("warn", approval_banner(item)),
              ("p", "Evaluación: " + item["id"] + " · " + str(item["created"]) + " · estado " + str(item["state"])),
              ("p", "Contexto: " + " / ".join(str(context.get(x) or "Sin asignar")
                                             for x in ("institution", "product", "component", "repository"))),
              ("p", "Cobertura: " + str(item.get("status", ""))),
              ("p", "Motores con evidencia: " + (", ".join(item["engines"]) or "ninguno")),
              ("p", "Motores sin evidencia: " + (", ".join(item["not_evaluated"]) or "ninguno")),
              ("p", "Hallazgos únicos: " + str(item["findings_count"]) +
                    " · Componentes SBOM: " + str(item["components_count"]))]
    summary = item.get("summary")
    if summary:
        blocks.append(("h2", "Resumen"))
        blocks.append(("p", str(summary.get("mensaje", ""))))
    rows = item.get("findings") or item.get("actions") or []
    if rows:
        blocks.append(("h2", "Hallazgos" if item.get("findings") else "Acciones de remediación"))
        for row in rows:
            where = str(row.get("path", row.get("location", ""))) + (":" + str(row["line"]) if row.get("line") else "")
            blocks.append(("p", "[" + str(row.get("severity", "")) + "] " + str(row.get("rule", "")) + " · " + where))
            blocks.append(("small", str(row.get("message", row.get("treatment", "")))))
    if item.get("tools"):
        blocks.append(("h2", "Herramientas y versiones"))
        for t in item["tools"]:
            blocks.append(("p", t["label"] + " · " + ", ".join(t["capabilities"]) + " · " + t["estado"] +
                           (" · bases " + t["bases"] if t["bases"] else "")))
            blocks.append(("mono", t["image"]))
    blocks.append(("h2", "Limitaciones"))
    for note in item["limitations"]:
        blocks.append(("p", "- " + str(note)))
    record = item.get("approval_record")
    if record and record.get("state") in ("aprobado", "publicado"):
        blocks.append(("h2", "Registro editorial"))
        for label, value in approval_rows(item):
            blocks.append(("mono" if label.startswith("Huella") else "p", label + ": " + value))
    footer = "OMEGA · " + approval_banner(item)
    return pdf.build(blocks, footer)

