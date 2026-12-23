"""Informes por evaluación (ejecutivo, técnico y de remediación) en HTML, PDF y JSON.

Son documentos técnicos generados por OMEGA. La aceptación de riesgo y la aprobación se gestionan en DefectDojo.
"""
from __future__ import annotations

from collections import Counter
import base64
from pathlib import Path
import hashlib
import html
import json
import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import catalog, config, data, engines, plazos, source_map
from .pdf import SEV_COLOR
from .plazos import PLAZO_DIAS

FILTER_SCRIPT = Path(__file__).with_name("findings-filter.js").read_text(encoding="utf-8")
FILTER_HASH = base64.b64encode(hashlib.sha256(FILTER_SCRIPT.encode()).digest()).decode()
REPORT_STYLE = Path(__file__).with_name("report.css").read_text(encoding="utf-8")
REPORT_STYLE_HASH = base64.b64encode(hashlib.sha256(REPORT_STYLE.encode()).digest()).decode()

TITLES = {"ejecutivo": "Informe Ejecutivo", "tecnico": "Evaluación Técnica",
          "remediacion": "Plan de Remediación"}



from .analisis import *  # noqa: F401,F403  (re-exporta el análisis para los llamadores existentes)
from .analisis import (_controles_fallidos, _fragmentos, _identidad_estable, add_finding, analyze,
    previous_ids, prioritize, risk_level, risk_reason, tool_versions, SEV_ORDER,
    PRIORITY_RULES, RISK_RULES, PRIORITIES, CVE_RE, SEVERITIES)


ESTADOS = {"queued": "En cola", "running": "En ejecución", "succeeded": "Finalizada", "partial": "Parcial",
           "failed": "Fallida", "cancelled": "Cancelada", "blocked": "Bloqueada", "interrupted": "Interrumpida",
           "cancelling": "Cancelando", "timed_out": "Tiempo agotado"}
try:
    HORA_LOCAL = ZoneInfo(config.ZONA_HORARIA)
except (ZoneInfoNotFoundError, ValueError):
    HORA_LOCAL = timezone(timedelta(hours=-3))  # imagen sin tzdata: UTC−3 fijo (Argentina no tiene horario de verano)
ETIQUETA_ZONA = "AR" if config.ZONA_HORARIA == "America/Argentina/Buenos_Aires" else config.ZONA_HORARIA
GUIA = {"IaC": "Ajustar la configuración del recurso para que cumpla el control: {message}",
        "SAST": "Corregir el código señalado y agregar una prueba que cubra el caso: {message}",
        "Flujo de datos": "Validar o sanear el dato antes de que llegue al destino señalado: {message}",
        "SCA": "Actualizar la dependencia a una versión corregida o documentar por qué no es alcanzable.",
        "Datos sensibles": "Quitar o enmascarar el dato y verificar que no quede en logs ni respaldos: {message}"}


def estado(valor) -> str:
    return ESTADOS.get(str(valor), str(valor))


def fecha(valor) -> str:
    try:
        momento = datetime.fromisoformat(str(valor))
    except ValueError:
        return str(valor)
    if momento.tzinfo is None:
        momento = momento.replace(tzinfo=timezone.utc)
    return momento.astimezone(HORA_LOCAL).strftime("%d/%m/%Y %H:%M") + f" ({ETIQUETA_ZONA})"


# Etiqueta y color de severidad compartidos por el informe HTML y el PDF (mismos valores que --sev-* de la consola, tema claro).
SEV_ETIQUETA = {"critica": "Crítica", "alta": "Alta", "media": "Media", "baja": "Baja", "info": "Info",
                "informativa": "Info", "indeterminada": "Indeterminada"}


def sev(valor) -> str:
    """Nombre legible de una severidad (con tilde y mayúscula inicial), igual en HTML y PDF."""
    return SEV_ETIQUETA.get(str(valor).lower(), str(valor))


def sev_html(valor) -> str:
    etiqueta = sev(valor)
    clase = " sev-" + etiqueta.lower().replace("í", "i") if etiqueta in SEV_COLOR else ""
    return "<span class='sev" + clase + "'>" + html.escape(etiqueta) + "</span>"


def dia(valor) -> str:
    return plazos.momento(valor).astimezone(HORA_LOCAL).strftime("%d/%m/%Y")


def seguimiento(row: dict) -> str:
    """Plazo de una acción del plan: vencimiento y estado al momento del informe."""
    if row.get("resolved"):
        return "Resuelto el " + dia(row["resolved"])
    texto = plazos.ESTADOS.get(row.get("due_state") or "", "")
    if row.get("due") and row.get("due_state") != "exceptuado":
        return "Vence el " + dia(row["due"]) + (" · " + texto if texto else "")
    return texto or "Sin plazo"


def resumen_plazos(conteo: dict | None) -> str:
    partes = [plazos.ESTADOS[k] + ": " + str(conteo[k]) for k in plazos.ESTADOS if conteo and conteo.get(k)]
    return " · ".join(partes)


def linea_tendencia(item: dict) -> str:
    """Hallazgos nuevos contra la evaluación anterior, con los campos que el informe ya trae."""
    if "previous_evaluation" not in item:
        return ""
    if not item["previous_evaluation"]:
        return "Tendencia: sin evaluación anterior para comparar."
    nuevos = int(item.get("new_findings") or 0)
    cantidad = ("1 hallazgo nuevo" if nuevos == 1 else f"{nuevos} hallazgos nuevos") if nuevos else "sin hallazgos nuevos"
    return "Tendencia: " + cantidad + " desde la evaluación anterior."


def aviso_vencidos(conteo: dict | None) -> str:
    """Alerta cuando hay plazos vencidos; los por vencer acompañan para anticiparse."""
    if not conteo or not conteo.get("vencido"):
        return ""
    return f"Plazos vencidos: {conteo['vencido']}" + (f" · por vencer: {conteo['por_vencer']}" if conteo.get("por_vencer") else "")


def lineas_metricas(m: dict | None) -> list[str]:
    """Métricas de remediación del repositorio y la rama, en frases para el informe ejecutivo."""
    if not m:
        return []
    sev = ", ".join(k + " " + str(m["abiertos_por_severidad"][k]) for k in SEV_ORDER if m["abiertos_por_severidad"].get(k))
    lineas = ["Hallazgos abiertos: " + str(m["abiertos"]) + (" (" + sev + ")" if sev else "")]
    if m["resueltos"]:
        lineas.append("Tiempo mediano de resolución: " + str(m["mediana_dias_resolucion"]).replace(".", ",") + " días, sobre " +
                      str(m["resueltos"]) + " hallazgos resueltos (" + ", ".join(
                          p + " " + str(v["mediana_dias"]).replace(".", ",") + " días" for p, v in m["resolucion_por_prioridad"].items()) + ")")
    else:
        lineas.append("Tiempo de resolución: sin hallazgos resueltos todavía en las evaluaciones de esta rama")
    if len(m["tendencia"]) > 1:
        lineas.append("Abiertos en las últimas evaluaciones: " + " → ".join(
            dia(t["fecha"]) + ": " + str(t["abiertos"]) for t in m["tendencia"]))
    return lineas


def titulo(f: dict) -> str:
    """Lo que el lector entiende: el mensaje del motor; la regla queda como dato secundario."""
    texto = str(f.get("message") or "").strip()
    return texto.split("\n", 1)[0][:200] if texto else str(f.get("rule", ""))


def grupo(f: dict) -> str:
    """Una causa, un trabajo: en IaC el recurso (archivo y línea de inicio); en el resto la regla en el archivo."""
    if f.get("capability") == "IaC":
        return str(f.get("path", "")) + (":" + str(f["line"]) if f.get("line") else "")
    return str(f.get("rule", "")) + " · " + str(f.get("path", ""))


def tratamiento(f: dict) -> str:
    propia = str(f.get("remediation") or "").strip()
    if propia:
        return propia
    guia = GUIA.get(f.get("capability"), "Confirmar que aplica y corregir: {message}")
    return guia.format(message=titulo(f))


def veredicto(findings: list, status: str, state: str | None = None) -> tuple[str, str]:
    bloqueantes = any(f["priority"] in ("P0", "P1") or f["severity"] == "critica" for f in findings)
    if status != "completa" or state not in (None, "succeeded"):
        return "Evaluación incompleta", ("No se puede concluir: completar la cobertura pendiente antes de decidir."
                                        + (" Además, hay hallazgos bloqueantes observados." if bloqueantes else ""))
    if bloqueantes:
        return "No apto", "Resolver los hallazgos P0, P1 y críticos antes de pasar a producción."
    if any(f["severity"] in ("alta", "media") for f in findings):
        return "Apto con condiciones", "Aceptar el pase solo con un plan de remediación con responsables y plazos."
    return "Apto en lo evaluado", "Sin hallazgos que bloqueen en las capacidades evaluadas."


def temas(findings: list, limite: int = 5) -> list[dict]:
    grupos: dict[str, list] = {}
    for f in findings:
        grupos.setdefault(grupo(f), []).append(f)
    orden = sorted(grupos.values(), key=lambda g: (min(PRIORITIES.index(f["priority"]) if f["priority"] in PRIORITIES
                                                       else len(PRIORITIES) for f in g), -len(g)))
    return [{"tema": titulo(g[0]) if len(g) == 1 else grupo(g[0]) + " · " + str(len(g)) + " controles",
             "prioridad": g[0]["priority"], "hallazgos": len(g)} for g in orden[:limite]]


def resumen_ejecutivo(base: dict) -> dict:
    findings = base["findings"]
    texto, decision = veredicto(findings, base.get("status", ""), base.get("state"))
    conteo = Counter(f["severity"] for f in findings)
    return {"veredicto": texto, "decision": decision, "riesgo": base.get("risk_level") or "Sin dato",
            "motivo_riesgo": motivo_riesgo(base),
            "severidades": {s: conteo[s] for s in SEV_ORDER if conteo[s]}, "temas": temas(findings),
            "plazos": base.get("plazos"), "metricas": base.get("metricas")}


def motivo_riesgo(item: dict) -> str:
    """El motivo, en el mismo renglón: aclara cuando el riesgo queda por debajo de la peor severidad."""
    motivo = str(item.get("risk_reason") or "")
    findings = item.get("findings") or []
    if item.get("risk_level") == "Medio" and any(f["severity"] == "alta" for f in findings):
        intel = item.get("intelligence") or {}
        fuentes = [nombre.upper() for nombre in ("kev", "epss") if not (intel.get(nombre) or {}).get("fetched")]
        if not intel.get("enabled"):
            fuentes = ["KEV", "EPSS"]
        if fuentes:
            motivo += "; sin datos de " + "/".join(fuentes) + " para concluir sobre explotación"
    sin_ejecutar = int(item.get("curls_no_ejecutadas") or 0)
    if sin_ejecutar:
        motivo += (f"; {sin_ejecutar} pruebas HTTP no pudieron ejecutarse (cobertura incompleta): "
                   "el riesgo no las incluye, no equivale a que cumplan")
    return motivo


def alcance_datos(documento: dict, inventario: dict) -> dict:
    """Cobertura documental, no validación dinámica de los datos."""
    from .web.informe import contrato

    if documento.get("info", {}).get("x-omega-inventario-datos") == 1:
        fichas = [op["x-omega-datos"] for ops in documento.get("paths", {}).values()
                  for op in ops.values() if isinstance(op, dict) and "x-omega-datos" in op]
    else:
        fichas = list(contrato.inventariar_datos(documento, inventario.get("fields", [])).values())
    return {"operaciones": len(fichas),
            "con_datos": sum(bool(f["campos"]) for f in fichas),
            "con_diferencias": sum(bool(f.get("inferidos_no_declarados")) for f in fichas)}


def linea_datos(item: dict) -> str:
    d = item.get("alcance_datos")
    if not d or not d["operaciones"]:
        return ""
    return (f'Inventario OpenAPI: {d["con_datos"]} de {d["operaciones"]} operaciones con evidencia de campos; '
            f'{d["con_diferencias"]} con campos inferidos no declarados. No es una validación dinámica.')


def report(eid: str, kind: str) -> dict | None:
    if kind not in {"ejecutivo", "tecnico", "remediacion"}:
        raise ValueError("Tipo de informe inválido")
    base = analyze(eid)
    if base is None:
        return None
    result = {"report_type": kind,
              "generated_at": datetime.now(timezone.utc).isoformat(), **base}
    if kind == "tecnico":
        with data.connect() as con:
            saved = con.execute("SELECT document,inventory FROM evaluation_contracts WHERE evaluation_id=?", (eid,)).fetchone()
        if saved:
            result["openapi_document"] = json.loads(saved["document"])
            result["source_inventory"] = json.loads(saved["inventory"])
            result["alcance_datos"] = alcance_datos(result["openapi_document"], result["source_inventory"])
        else:
            try:
                result["source_inventory"] = source_map.inventory(eid)
            except (OSError, ValueError):
                result["source_inventory"] = None
        result["fragmentos"] = _fragmentos(eid, result.get("findings") or [])
        # Pruebas HTTP ad-hoc: veredicto y criterio por prueba y paso. La captura SVG (hasta 2 MB por prueba) no viaja
        # en el JSON: queda su huella y se baja de /api/evaluations/{id}/curls/{prueba}/captura.svg.
        from .curls import evaluacion as curls_evaluacion
        pruebas = curls_evaluacion.resultados(eid)
        if pruebas:
            result["curls"] = pruebas
    if kind == "ejecutivo":
        result["summary"] = {
            "evaluaciones": 1, "hallazgos_observados": base["findings_count"],
            "componentes_inventariados": base["components_count"],
            "motores_con_evidencia": len(base["engines"]),
            "motores_no_evaluados": base["not_evaluated"],
            "mensaje": "Resultado técnico; no constituye aceptación de riesgo, que se gestiona en DefectDojo.",
            **resumen_ejecutivo(base)}
        result.pop("findings")
    elif kind == "remediacion":
        result["actions"] = [
            {"finding_id": f["id"], "rule": f["rule"], "location": f["path"],
             "line": f["line"], "severity": f["severity"], "priority": f["priority"],
             "title": titulo(f), "group": grupo(f), "treatment": tratamiento(f),
             "due_days": f.get("due_days", PLAZO_DIAS.get(f["priority"])), "detected": f.get("detectado"),
             "due": f.get("vence"), "due_state": f.get("plazo_estado"), "resolved": f.get("resuelto")}
            for f in base["findings"]
        ]
        result.pop("findings")
    return result


VEREDICTO_CURL = {"cumple": "Cumple", "no_cumple": "No cumple", "error": "Error: no se pudo ejecutar"}
ETIQUETA_SEVERIDAD = {"critica": "Crítica", "alta": "Alta", "media": "Media", "baja": "Baja", "informativa": "Informativa"}


def severidad_curl(prueba: dict) -> str:
    """Severidad declarada de la prueba y, si el gate la trata como bloqueante, la marca (visible en HTML y PDF)."""
    texto = ETIQUETA_SEVERIDAD.get(prueba.get("severidad"), str(prueba.get("severidad") or "Media"))
    return texto + (" · BLOQUEANTE" if prueba.get("bloqueante") else "")


AVISO_PDF_CURLS = ("Este PDF muestra la evidencia de las pruebas HTTP como texto. La captura como imagen SVG está en "
                   "el informe HTML y en la API de la evaluación.")


def linea_curl(paso: dict) -> str:
    """Criterio de un paso con esperado y obtenido (ya tapados al guardar)."""
    texto = paso.get("asercion") or paso.get("motivo") or "Todas las aserciones se cumplen"
    if paso.get("esperado") or paso.get("obtenido"):
        texto += f" · esperado: {paso.get('esperado') or '-'} · obtenido: {paso.get('obtenido') or '-'}"
    return texto


def con_alcance_en_th(documento: str) -> str:
    """Declara scope en cada th: col dentro de thead y row en el resto (el texto de terceros ya viene escapado)."""
    documento = re.sub(r"<thead>.*?</thead>", lambda m: m.group(0).replace("<th>", "<th scope='col'>"), documento, flags=re.S)
    return documento.replace("<th>", "<th scope='row'>")


HUELLA = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{7,64}")
OMITIDO = "valor no válido omitido"
SIN_FUENTE = "Sin commit ni huella de la fuente en los metadatos del informe"


def trazabilidad(item: dict) -> dict:
    """Lo que un auditor necesita para repetir la lectura: huellas de la evidencia, alcance y datos de la fuente.

    Solo viajan valores con forma de huella o de commit; cualquier otra cosa (incluido un secreto pegado por error) se
    reemplaza por un aviso. El texto libre, como el nombre del motor, se escapa al dibujar.
    """
    con_evidencia, sin_evidencia = item.get("engines") or [], item.get("not_evaluated") or []
    fuente = []
    for etiqueta, clave, forma in (("Commit", "commit", COMMIT), ("Huella de la fuente", "source_sha256", HUELLA)):
        valor = item.get(clave)
        if valor:
            fuente.append((etiqueta, str(valor) if forma.fullmatch(str(valor)) else OMITIDO))
    return {
        "alcance": "Alcance: " + str(len(con_evidencia)) + " de " + str(len(con_evidencia) + len(sin_evidencia)) +
                   " motores con evidencia · Sin evidencia: " + (", ".join(sin_evidencia) or "ninguno"),
        "fuente": fuente,
        "aviso": None if fuente else SIN_FUENTE,
        "huellas": [(str(a.get("motor", ""))[:80], a["sha256"] if HUELLA.fullmatch(str(a.get("sha256"))) else OMITIDO,
                     fecha(a["created"]) if a.get("created") else "Sin fecha") for a in item.get("artifacts") or []]}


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
        "<a class='salto' href='#contenido'>Saltar al contenido</a><main id='contenido'>",
        "<h1>OMEGA | " + esc(typ) + "</h1>",
        "<p class='status'><strong>" + esc(estado_editorial(item)) + "</strong> · " + esc(item["id"]) + "</p>",
        "<p>" + esc(context_str if context else item.get("source_name") or "Fuente sin identificar") + "</p>",
        "<p>Rama declarada: " + esc(item.get("branch") or "Sin registrar") + "</p>",
        "<p>Evaluación: " + esc(fecha(item["created"])) + " · Estado: " + esc(estado(item["state"])) + "</p>",
        "<p>Hallazgos únicos: " + esc(item["findings_count"]) + " · Componentes SBOM: " +
        esc(item["components_count"]) + "</p>",
        "<p>Motores con evidencia: " + esc(", ".join(item["engines"]) or "ninguno") + "</p>",
        "<p>Motores sin evidencia: " + esc(", ".join(item["not_evaluated"]) or "ninguno") + "</p>",
    ]
    rows = item.get("findings") or item.get("actions") or []
    summary = item.get("summary") or {}
    if summary.get("veredicto"):
        parts.append("<h2>Veredicto: " + esc(summary["veredicto"]) + "</h2><p><strong>Decisión que se pide:</strong> " +
                     esc(summary["decision"]) + "</p><p>Riesgo técnico: <strong>" + esc(summary["riesgo"]) +
                     "</strong> · " + esc(summary["motivo_riesgo"]) + "</p><p>Cobertura: " +
                     esc(item.get("status", "")) + " · " + str(len(item["engines"])) + " de " +
                     str(len(item["engines"]) + len(item["not_evaluated"])) + " motores con evidencia</p>")
        if linea_tendencia(item):
            parts.append("<p>" + esc(linea_tendencia(item)) + "</p>")
        if summary["severidades"]:
            parts.append("<h2>Hallazgos por severidad</h2><table><thead><tr><th>Severidad</th><th>Hallazgos</th></tr></thead><tbody>" +
                         "".join("<tr><td>" + sev_html(k) + "</td><td>" + str(n) + "</td></tr>" for k, n in summary["severidades"].items()) +
                         "<tr><th>Total</th><td>" + str(sum(summary["severidades"].values())) + "</td></tr></tbody></table>")
        else:
            parts.append("<p>Sin hallazgos en lo evaluado.</p>")
        if aviso_vencidos(summary.get("plazos")):
            aviso = aviso_vencidos(summary["plazos"]).split(" · ", 1)
            parts.append("<div class='warning'><strong>" + esc(aviso[0]) + "</strong>" +
                         (" · " + esc(aviso[1]) if len(aviso) > 1 else "") + "</div>")
        if resumen_plazos(summary.get("plazos")):
            parts.append("<p><strong>Plazos de remediación:</strong> " + esc(resumen_plazos(summary["plazos"])) + "</p>")
        if lineas_metricas(summary.get("metricas")):
            parts.append("<h2>Métricas de remediación</h2><ul>" + "".join(
                "<li>" + esc(x) + "</li>" for x in lineas_metricas(summary["metricas"])) + "</ul>")
        if summary["temas"]:
            parts.append("<h2>Temas principales</h2><ol>" + "".join(
                "<li><strong>" + esc(t["prioridad"]) + "</strong> · " + esc(t["tema"]) + "</li>" for t in summary["temas"]) + "</ol>")
    if item["report_type"] == "tecnico":
        parts.append("<h2>Resumen de la evaluación</h2><p>Riesgo técnico: <strong>" +
                     esc(item.get("risk_level") or "Sin dato") + "</strong> · " +
                     esc(motivo_riesgo(item)) + "</p>")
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
                         "".join("<th>"+esc(sev(v) if field == "severity" else v)+"</th>" for v in levels)+"</tr></thead><tbody>")
            for cap in capabilities:
                parts.append("<tr><th>"+esc(cap)+"</th>"+"".join("<td>"+str(counts[cap,v])+"</td>" for v in levels)+"</tr>")
            parts.append("</tbody></table>")
        if findings:
            parts.append("<h2>Lo primero a atender</h2><ol>")
            for f in findings[:25]:
                parts.append("<li><strong>"+esc(f["priority"])+" · "+esc(titulo(f))+"</strong> · "+
                             esc(f["path"])+" · "+esc(f["rule"])+"</li>")
            parts.append("</ol>")
        if linea_datos(item):
            parts.append("<h2>Inventario de datos de la API</h2><p>" + esc(linea_datos(item)) + "</p>")
        parts.append("<h2>Cobertura por capacidad</h2><ul>")
        for cap, details in item.get("coverage", {}).items():
            parts.append("<li>"+esc(cap)+" · "+esc(details["estado"].replace("_"," "))+"</li>")
        parts.append("</ul>")
    if item.get("curls"):
        parts.append("<h2>Pruebas HTTP ad-hoc</h2><table><thead><tr><th>Prueba</th><th>Paso</th><th>Criterio</th>"
                     "<th>Severidad</th><th>Veredicto</th></tr></thead><tbody>")
        for prueba in item["curls"]:
            for paso in prueba.get("pasos") or [{**prueba, "paso": "-"}]:
                parts.append("<tr><td>" + esc(prueba["nombre"]) + "</td><td>" + esc(paso["paso"]) + "</td><td>" +
                             esc(linea_curl(paso)) + "</td><td>" + esc(severidad_curl(prueba)) + "</td><td>" +
                             esc(VEREDICTO_CURL.get(paso["veredicto"], "Error")) + "</td></tr>")
        parts.append("</tbody></table>")
    if rows and item["report_type"] == "tecnico":
        parts.append("<h2>Hallazgos por prioridad</h2>")
        parts.append('<form id="report-filters"><label>Buscar <input name="query" type="search" placeholder="Regla, archivo o descripción"></label> <label>Prioridad <select name="priority"></select></label> <label>Severidad <select name="severity"></select></label> <label>Motor <select name="engine"></select></label> <button type="button" name="prev">Anterior</button> <button type="button" name="next">Siguiente</button> <output aria-live="polite"></output></form>')
        for priority in dict.fromkeys(f.get("priority","") for f in rows):
            group = [f for f in rows if f.get("priority","") == priority]
            parts.append("<details class='finding-group'><summary>"+esc(priority)+" · "+str(len(group))+" hallazgos</summary><ul>")
            for f in group:
                attrs=" ".join("data-"+key+"='"+esc(f.get(key,""))+"'" for key in ("priority","severity","engine"))
                parts.append("<li "+attrs+"><strong>"+esc(titulo(f))+"</strong> · "+sev_html(f.get("severity",""))+
                             " · "+esc(", ".join(f.get("motores") or [f.get("engine", "")]))+"<br>"+esc(f.get("path",""))+
                             (":"+esc(f["line"]) if f.get("line") else "")+" · Regla "+esc(f.get("rule",""))+
                             ("<p>"+esc(f["message"])+"</p>" if f.get("message") and titulo(f) != str(f["message"]).strip() else ""))
                if f.get("remediation") and str(f["remediation"]).strip() != str(f.get("message","")).strip():
                    parts.append("<p>Remediación: "+esc(f["remediation"])+"</p>")
                parts.append("</li>")
            parts.append("</ul></details>")
    elif rows:
        parts.append("<h2>Trabajos de remediación</h2><p>Agrupados por causa: un trabajo resuelve todas sus filas. "
                     "El plazo es el sugerido por prioridad y corre desde la primera evaluación que detectó el hallazgo; "
                     "el responsable lo asigna el equipo.</p>")
        for nombre, filas in agrupar(rows).items():
            primera = filas[0]
            parts.append("<h3>"+esc(nombre)+" · "+esc(primera.get("priority",""))+" · plazo sugerido "+
                         esc(plazo(primera))+"</h3><p>Responsable: Sin asignar</p><table><thead><tr>"
                         "<th>Hallazgo</th><th>Severidad</th><th>Ubicación</th><th>Acción</th><th>Plazo</th></tr></thead><tbody>")
            for f in filas:
                parts.append("<tr><td>"+esc(f.get("title") or f.get("rule",""))+"<br><small>"+esc(f.get("rule",""))+
                             "</small></td><td>"+sev_html(f.get("severity",""))+"</td><td>"+
                             esc(f.get("path",f.get("location","")))+(":"+esc(f["line"]) if f.get("line") else "")+
                             "</td><td>"+esc(f.get("treatment") or tratamiento(f))+"</td><td>"+
                             esc(seguimiento(f))+"</td></tr>")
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
                    parts.append("<li>"+esc(label)+" · "+esc(f["path"])+":"+esc(f.get("line") or "—")+" · "+esc(", ".join(f.get("motores") or [f["engine"]]))+"</li>")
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
        plegada = item["report_type"] == "ejecutivo"  # el ejecutivo ve la cobertura arriba; el detalle queda a un clic
        parts.append("<details><summary>Herramientas y versiones (" + str(len(item["tools"])) + ")</summary>" if plegada
                     else "<h2>Herramientas y versiones</h2>")
        parts.append("<table><thead><tr><th>Motor</th><th>Capacidades</th>"
                     "<th>Imagen (digest)</th><th>Estado</th><th>Bases</th></tr></thead><tbody>")
        for t in item["tools"]:
            parts.append("<tr><td>" + esc(t["label"]) + "</td><td>" + esc(", ".join(t["capabilities"])) + "</td><td>" +
                         esc(t["image"]) + "</td><td>" + esc(t["estado"]) + "</td><td>" + esc(t["bases"] or "—") + "</td></tr>")
        parts.append("</tbody></table>")
        if plegada:
            parts.append("</details>")
    traza = trazabilidad(item)
    parts.append("<h2>Trazabilidad de la evidencia</h2><p>" + esc(traza["alcance"]) + "</p>")
    for etiqueta, valor in traza["fuente"]:
        parts.append("<p>" + esc(etiqueta) + ": <code>" + esc(valor) + "</code></p>")
    if traza["aviso"]:
        parts.append("<p class='warning'>" + esc(traza["aviso"]) + "</p>")
    if traza["huellas"]:
        parts.append("<table><thead><tr><th>Motor</th><th>SHA-256</th><th>Fecha</th></tr></thead><tbody>")
        for motor, huella, cuando in traza["huellas"]:
            parts.append("<tr><td>" + esc(motor) + "</td><td><code>" + esc(huella) + "</code></td><td>" + esc(cuando) + "</td></tr>")
        parts.append("</tbody></table>")
    else:
        parts.append("<p>No hay artefactos con huella en esta evaluación.</p>")
    parts.append("<h2>Limitaciones</h2><div class='warning'><ul>")
    for note in item["limitations"]:
        parts.append("<li>"+esc(note)+"</li>")
    parts.append("</ul></div>")
    if item.get("approval_record"):
        parts.append("<h2>Registro editorial</h2><table><tbody>")
        for label, value in registro_editorial(item):
            parts.append("<tr><th>" + esc(label) + "</th><td>" + esc(value) + "</td></tr>")
        parts.append("</tbody></table>")
    parts.append("<p>" + esc(ACLARACION) + "</p>")
    parts.append("</main>")
    if rows and item["report_type"] == "tecnico":
        parts.append("<script>"+FILTER_SCRIPT+"</script>")
    parts.append("</body></html>")
    return con_alcance_en_th("".join(parts)).encode("utf-8")


LEYENDA = "INFORME TÉCNICO GENERADO POR OMEGA"


def leyenda(kind: str) -> str:
    return {"ejecutivo": "INFORME EJECUTIVO GENERADO POR OMEGA",
            "remediacion": "PLAN DE REMEDIACIÓN GENERADO POR OMEGA"}.get(kind, LEYENDA)


ESTADOS_EDITORIALES = {"borrador": "BORRADOR VERSIONADO NO APROBADO", "en_revision": "EN REVISIÓN",
                       "aprobado": "APROBADO CON CUATRO OJOS · PENDIENTE DE PUBLICACIÓN",
                       "rechazado": "RECHAZADO EN REVISIÓN", "publicado": "APROBADO CON CUATRO OJOS Y PUBLICADO"}


def estado_editorial(item: dict) -> str:
    """Leyenda del encabezado: sin versión, el informe es solo técnico; versionado, dice su estado de aprobación."""
    record = item.get("approval_record")
    if not record:
        return leyenda(item["report_type"])
    text = ESTADOS_EDITORIALES.get(record["state"], "ESTADO DESCONOCIDO") + " · versión " + str(record["version"])
    if not item.get("integrity_ok", True):
        text += " · HUELLA SHA-256 NO COINCIDE: NO USAR"
    return text


def registro_editorial(item: dict) -> list[tuple[str, str]]:
    r = item["approval_record"]
    return [("Versión", str(r["version"])),
            ("Huella SHA-256 del contenido", r["sha256"]),
            ("Preparado por", f"{r['created_by']} · {r['created']}"),
            ("Enviado a revisión", f"{r.get('submitted_by') or '-'} · {r.get('submitted') or '-'}"),
            ("Decisión", f"{r.get('reviewed_by') or '-'} · {r.get('reviewed') or '-'}"),
            ("Justificación", r.get("justification") or "-"),
            ("Publicado", f"{r.get('published_by') or '-'} · {r.get('published') or '-'}"),
            ("Resultado parcial", "sí" if r.get("partial") else "no")]


def agrupar(rows: list) -> dict[str, list]:
    """Agrupa acciones por causa, con los grupos de mayor prioridad primero."""
    grupos: dict[str, list] = {}
    for f in rows:
        grupos.setdefault(f.get("group") or grupo(f), []).append(f)
    clave = lambda g: min(PRIORITIES.index(f.get("priority")) if f.get("priority") in PRIORITIES else len(PRIORITIES)
                          for f in g)
    return dict(sorted(grupos.items(), key=lambda kv: clave(kv[1])))


def plazo(f: dict) -> str:
    dias = f.get("due_days") or PLAZO_DIAS.get(f.get("priority"))
    return str(dias) + " días" if dias else "a definir"
ACLARACION = ("Documento técnico generado por OMEGA. No constituye aceptación de riesgo: el tratamiento de cada "
              "hallazgo se gestiona en DefectDojo.")


def _filas_pdf(anchos: tuple, cabecera: tuple, filas: list[tuple]) -> list[tuple]:
    return [("fila_cab", (anchos, cabecera))] + [("fila", (anchos, tuple(str(c) for c in f))) for f in filas]


def _inventario_pdf(item: dict) -> list[tuple]:
    """Mismas secciones y orden que «Partes del repositorio y endpoints» del informe HTML."""
    inventory = item["source_inventory"]
    blocks: list[tuple] = [("h2", "Partes del repositorio y endpoints")]
    if inventory is None:
        return blocks + [("p", "Fuente de esta evaluación no disponible.")]
    blocks += [("h2", "Partes y servicios"),
               ("small", "Clasificación inferida de manifiestos y rutas del código. El despliegue efectivo requiere validación.")]
    blocks += [("p", "- " + part["nombre"] + " · " + (part["carpeta"] or "/") + " · " +
                ("Producción inferida" if part["produccion"] else "Desarrollo y pruebas inferidos"))
               for part in inventory["parts"]]
    blocks.append(("h2", "Contrato OpenAPI y rutas detectadas"))
    if inventory["endpoints"]:
        blocks += _filas_pdf((0.10, 0.34, 0.16, 0.40), ("Método", "Ruta", "Origen", "Ubicación"), [
            (ep["metodo"], ep["ruta"], ep["origen"], ep["archivo"] + (":" + str(ep["linea"]) if ep["linea"] else ""))
            for ep in inventory["endpoints"]])
    else:
        blocks.append(("p", "Sin rutas reconocidas por los patrones analizados."))
    blocks += [("h2", "Cómo viajan los datos"),
               ("small", "Destinos HTTP literales reconocidos en llamadas a requests, httpx y fetch. "
                         "Los campos provienen de claves explícitas de la llamada.")]
    flows = inventory.get("destinations", [])
    blocks += [("p", str(f["file"]) + ":" + str(f["line"]) + " -> " + (", ".join(f["fields"]) or "Campos sin identificar") +
                " -> " + str(f["method"]) + " " + str(f["host"])) for f in flows]
    if not flows:
        blocks.append(("p", "Sin destinos identificados en las llamadas compatibles."))
    blocks.append(("h2", "Higiene del repositorio"))
    blocks += [("p", "- " + " · ".join(str(x) for x in fila)) for fila in inventory.get("hygiene", [])]
    blocks.append(("h2", "Archivos de claves y certificados"))
    blocks += [("p", "- " + str(path)) for path in inventory.get("crypto_files", [])]
    if not inventory.get("crypto_files"):
        blocks.append(("p", "Sin archivos con extensiones reconocidas."))
    blocks.append(("h2", "Qué actualizar primero"))
    sca = [f for f in item.get("findings", []) if f.get("package")]
    if sca:
        blocks += _filas_pdf((0.16, 0.34, 0.20, 0.30), ("Prioridad (P0–P4)", "Dependencia", "Instalada", "Corrección informada"), [
            (f["priority"], f["package"], f["installed"], f["fixed"] or "Sin versión informada") for f in sca])
    else:
        blocks.append(("p", "Sin hallazgos de dependencias en la evidencia disponible."))
    if inventory["skipped"]:
        blocks.append(("small", "Lectura parcial: " + str(inventory["skipped"]) + " archivos omitidos o incompletos."))
    return blocks


def as_pdf(item: dict) -> bytes:
    from . import pdf
    context = item.get("context") or {}
    kind = item["report_type"]
    summary = item.get("summary") or {}
    total_motores = len(item["engines"]) + len(item["not_evaluated"])
    blocks = [("h1", "OMEGA | " + TITLES.get(kind, "Informe")),
              ("warn", estado_editorial(item)),
              ("h2", "Resumen")]
    if summary.get("veredicto"):
        blocks.append(("warn", "Veredicto: " + summary["veredicto"]))
    blocks += [("p", "Hallazgos únicos: " + str(item["findings_count"]) +
                " · Componentes SBOM: " + str(item["components_count"])),
               ("p", "Cobertura: " + str(item.get("status", "")) + " · " + str(len(item["engines"])) + " de " +
                str(total_motores) + " motores con evidencia")]
    if summary.get("veredicto"):
        if linea_tendencia(item):
            blocks.append(("p", linea_tendencia(item)))
        if aviso_vencidos(summary.get("plazos")):
            blocks.append(("warn", aviso_vencidos(summary["plazos"])))
        blocks += [("p", "Decisión que se pide: " + summary["decision"]),
                   ("p", "Riesgo técnico: " + summary["riesgo"] + " · " + summary["motivo_riesgo"])]
    elif kind == "tecnico":
        blocks.append(("p", "Riesgo técnico: " + str(item.get("risk_level") or "Sin dato")))
    if item.get("actions"):
        blocks.append(("p", "Acciones de remediación: " + str(len(item["actions"])) + " en " +
                       str(len(agrupar(item["actions"]))) + " trabajos"))
    blocks += [("p", "Evaluación: " + item["id"] + " · " + fecha(item["created"]) + " · estado " + estado(item["state"])),
               ("p", "Contexto: " + " / ".join(str(context.get(x) or "Sin asignar")
                                              for x in ("institution", "product", "component", "repository"))),
               ("p", "Rama declarada: " + str(item.get("branch") or "Sin registrar")),
               ("p", "Motores con evidencia: " + (", ".join(item["engines"]) or "ninguno")),
               ("p", "Motores sin evidencia: " + (", ".join(item["not_evaluated"]) or "ninguno"))]
    if summary.get("veredicto"):
        if summary["severidades"]:
            blocks.append(("h2", "Hallazgos por severidad"))
            blocks += _filas_pdf((0.5, 0.5), ("Severidad", "Hallazgos"),
                                 [(sev(k), v) for k, v in summary["severidades"].items()] +
                                 [("Total", sum(summary["severidades"].values()))])
        else:
            blocks.append(("p", "Sin hallazgos en lo evaluado."))
        if resumen_plazos(summary.get("plazos")):
            blocks.append(("p", "Plazos de remediación: " + resumen_plazos(summary["plazos"])))
        if lineas_metricas(summary.get("metricas")):
            blocks.append(("h2", "Métricas de remediación"))
            blocks += [("p", x) for x in lineas_metricas(summary["metricas"])]
        if summary["temas"]:
            blocks.append(("h2", "Temas principales"))
            blocks += [("p", str(i) + ". " + t["prioridad"] + " · " + t["tema"]) for i, t in enumerate(summary["temas"], 1)]
    if summary.get("mensaje"):
        blocks.append(("small", str(summary["mensaje"])))
    findings = item.get("findings") or []
    if kind == "tecnico":
        blocks += [("h2", "Resumen de la evaluación"),
                   ("p", "Riesgo técnico: " + str(item.get("risk_level") or "Sin dato") + " · " + motivo_riesgo(item))]
        for title, field, levels in (("Tipo de hallazgo por prioridad", "priority", PRIORITIES),
                                     ("Tipo de hallazgo por criticidad", "severity", tuple(SEV_ORDER))):
            counts = Counter((f["capability"], f.get(field)) for f in findings)
            blocks.append(("h2", title))
            for cap in sorted({f["capability"] for f in findings}) or ["Sin hallazgos"]:
                blocks.append(("p", cap + ": " + ", ".join((sev(v) if field == "severity" else v) + " " + str(counts[cap, v])
                                                           for v in levels if counts[cap, v])))
        if findings:
            blocks.append(("h2", "Lo primero a atender"))
            blocks += [("p", str(i) + ". " + f["priority"] + " · " + titulo(f) + " · " + f["path"])
                       for i, f in enumerate(findings[:25], 1)]
        if linea_datos(item):
            blocks += [("h2", "Inventario de datos de la API"), ("p", linea_datos(item))]
        blocks.append(("h2", "Cobertura por capacidad"))
        blocks += [("p", cap + " · " + d["estado"].replace("_", " ")) for cap, d in item.get("coverage", {}).items()]
    if item.get("curls"):
        from .curls import captura, evaluacion as curls_evaluacion
        blocks += [("h2", "Pruebas HTTP ad-hoc"), ("small", AVISO_PDF_CURLS)]
        for prueba in item["curls"]:
            blocks.append(("p", prueba["nombre"] + " · " + VEREDICTO_CURL.get(prueba["veredicto"], "Error") +
                           " · severidad " + severidad_curl(prueba)))
            for paso in prueba.get("pasos") or []:
                blocks.append(("small", "Paso " + paso["paso"] + ": " + VEREDICTO_CURL.get(paso["veredicto"], "Error") +
                               " · " + linea_curl(paso)))
        # Equivalente textual de la captura: las mismas líneas ya tapadas que dibuja el SVG, en Courier.
        for prueba in curls_evaluacion.capturas(item["id"]):
            if prueba["svg"]:
                blocks.append(("mono", "\n".join(captura.texto(prueba["svg"]))))
            elif prueba.get("svg_omitido"):
                blocks.append(("small", "Captura de «" + prueba["nombre"] + "» omitida por el tope de tamaño del informe; "
                               "se baja de la API."))
    if kind == "tecnico":
        if findings:
            blocks.append(("h2", "Hallazgos por prioridad"))
            blocks += _filas_pdf((0.10, 0.10, 0.34, 0.26, 0.20), ("Prioridad", "Severidad", "Hallazgo", "Ubicación", "Regla"), [
                (row.get("priority", ""), sev(row.get("severity", "")),
                 titulo(row) + ("\nRemediación: " + str(row["remediation"]) if row.get("remediation") else ""),
                 str(row.get("path", "")) + (":" + str(row["line"]) if row.get("line") else ""),
                 row.get("rule", "")) for row in findings])
    actions = item.get("actions") or []
    if actions:
        blocks.append(("h2", "Trabajos de remediación"))
        for nombre, filas in agrupar(actions).items():
            blocks.append(("h2", nombre + " · " + str(filas[0].get("priority", "")) + " · plazo sugerido " +
                           plazo(filas[0]) + " · responsable: Sin asignar"))
            blocks += _filas_pdf((0.10, 0.22, 0.20, 0.30, 0.18),
                                 ("Severidad", "Hallazgo", "Ubicación", "Acción", "Plazo"), [
                (sev(row.get("severity", "")), row.get("title") or row.get("rule", ""),
                 str(row.get("location", "")) + (":" + str(row["line"]) if row.get("line") else ""),
                 row.get("treatment", ""), seguimiento(row)) for row in filas])
    if "source_inventory" in item:
        blocks += _inventario_pdf(item)
    if item.get("tools"):
        blocks.append(("h2", "Herramientas y versiones"))
        blocks += _filas_pdf((0.12, 0.14, 0.32, 0.26, 0.16), ("Motor", "Capacidades", "Imagen (digest)", "Estado", "Bases"), [
            (t["label"], ", ".join(t["capabilities"]), t["image"], t["estado"], t["bases"] or "-")
            for t in item["tools"]])
    traza = trazabilidad(item)
    blocks += [("h2", "Trazabilidad de la evidencia"), ("p", traza["alcance"])]
    blocks += [("p", etiqueta + ": " + valor) for etiqueta, valor in traza["fuente"]]
    if traza["aviso"]:
        blocks.append(("warn", traza["aviso"]))
    if traza["huellas"]:
        blocks += _filas_pdf((0.14, 0.62, 0.24), ("Motor", "SHA-256", "Fecha"), traza["huellas"])
    else:
        blocks.append(("p", "No hay artefactos con huella en esta evaluación."))
    blocks.append(("h2", "Limitaciones"))
    for note in item["limitations"]:
        blocks.append(("p", "- " + str(note)))
    if item.get("approval_record"):
        blocks.append(("h2", "Registro editorial"))
        for label, value in registro_editorial(item):
            blocks.append(("mono" if label.startswith("Huella") else "p", label + ": " + value))
    blocks.append(("p", ACLARACION))
    leyenda_pie = estado_editorial(item)
    footer = leyenda_pie if "OMEGA" in leyenda_pie else "OMEGA · " + leyenda_pie
    return pdf.build(blocks, footer)
