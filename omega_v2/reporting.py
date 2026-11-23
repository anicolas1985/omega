"""Normalización exacta de evidencia y reportes técnicos NO aprobados."""
from __future__ import annotations

import hashlib
import html
import json
from datetime import datetime, timezone

from . import catalog, data

SEVERITIES = {"error": "alta", "warning": "media", "note": "informativa",
              "none": "informativa"}


def analyze(eid: str) -> dict | None:
    evaluation = data.get(eid)
    if not evaluation:
        return None
    available = sorted(item["motor"] for item in evaluation["artifacts"])
    missing = sorted(set(data.enabled_motors()) - set(available))
    findings = []
    seen: set[str] = set()
    components: set[tuple[str, str, str]] = set()
    issues = []
    for motor in available:
        try:
            artifact = json.loads(data.artifact_bytes(eid, motor))
        except (ValueError, OSError, json.JSONDecodeError):
            issues.append("Artefacto " + motor + " no legible")
            continue
        if motor == "semgrep":
            for run in artifact.get("runs", []):
                if not isinstance(run, dict):
                    continue
                for item in run.get("results", []):
                    if not isinstance(item, dict):
                        continue
                    places = item.get("locations") or []
                    p = places[0].get("physicalLocation", {}) if places and isinstance(places[0], dict) else {}
                    location = p.get("artifactLocation", {}) if isinstance(p, dict) else {}
                    region = p.get("region", {}) if isinstance(p, dict) else {}
                    rule = str(item.get("ruleId") or "indeterminada")[:160]
                    path = str(location.get("uri") or "")[:300] if isinstance(location, dict) else ""
                    line = region.get("startLine") if isinstance(region, dict) else None
                    if not isinstance(line, int) or line < 1:
                        line = None
                    level = str(item.get("level") or "warning").lower()[:30]
                    msg = item.get("message")
                    message = str(msg.get("text", "") if isinstance(msg, dict) else (msg or ""))[:500]
                    identity = "\x00".join((motor, rule, path, str(line or "")))
                    fid = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
                    if fid in seen:
                        continue
                    seen.add(fid)
                    findings.append({"id": fid, "engine": motor, "rule": rule,
                                     "severity": SEVERITIES.get(level, "indeterminada"),
                                     "priority": "pendiente_contexto",
                                     "path": path, "line": line, "message": message})
        elif motor == "trivy":
            for block in artifact.get("Results", []):
                if not isinstance(block, dict):
                    continue
                target = str(block.get("Target", ""))[:300]
                for vuln in block.get("Vulnerabilities") or []:
                    if not isinstance(vuln, dict):
                        continue
                    rule = str(vuln.get("VulnerabilityID") or "Vulnerabilidad")[:160]
                    package = str(vuln.get("PkgName") or "")[:160]
                    version = str(vuln.get("InstalledVersion") or "")[:100]
                    source = "\\x00".join((motor, rule, target, package, version))
                    fid = hashlib.sha256(source.encode()).hexdigest()[:24]
                    if fid in seen:
                        continue
                    seen.add(fid)
                    raw = str(vuln.get("Severity") or "UNKNOWN").upper()
                    severity = {"CRITICAL": "critica", "HIGH": "alta",
                                "MEDIUM": "media", "LOW": "baja",
                                "UNKNOWN": "indeterminada"}.get(raw, "indeterminada")
                    findings.append({
                        "id": fid, "engine": motor, "rule": rule,
                        "severity": severity, "priority": "pendiente_contexto",
                        "path": target, "line": None,
                        "message": (package + " " + version + " · " +
                                    str(vuln.get("Title") or ""))[:500]})
        elif motor == "cdxgen":
            for component in artifact.get("components", []):
                if not isinstance(component, dict):
                    continue
                components.add((str(component.get("name") or "")[:180],
                                str(component.get("version") or "")[:100],
                                str(component.get("type") or "")[:40]))
    context = catalog.lineage(evaluation["repository_id"]) if evaluation.get("repository_id") else None
    status = "parcial" if missing or evaluation["state"] != "succeeded" or issues else "completa"
    return {"id": eid, "created": evaluation["created"], "state": evaluation["state"],
            "status": status, "context": context, "engines": available,
            "not_evaluated": missing, "artifacts": evaluation["artifacts"],
            "findings": sorted(findings, key=lambda x:(x["severity"],x["rule"],x["path"])),
            "findings_count": len(findings), "components_count": len(components),
            "limitations": [
                "Informe generado automáticamente, pendiente de revisión y aprobación SAE.",
                "La severidad técnica no equivale a prioridad de remediación ni riesgo de negocio.",
                "No hay enriquecimiento KEV/EPSS ni evaluación de explotabilidad en este informe.",
                "Una evaluación es una fotografía fechada: su vigencia cambia con el código y las amenazas.",
                "Sin hallazgos no significa ausencia de vulnerabilidades.",
            ] + issues}


def report(eid: str, kind: str) -> dict | None:
    if kind not in {"ejecutivo", "tecnico", "remediacion"}:
        raise ValueError("Tipo de informe inválido")
    base = analyze(eid)
    if base is None:
        return None
    result = {"report_type": kind, "approval": "borrador_no_aprobado",
              "generated_at": datetime.now(timezone.utc).isoformat(), **base}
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
    typ = item["report_type"].capitalize()
    context = item.get("context") or {}
    context_str = " / ".join(str(context.get(x) or "Sin asignar")
                             for x in ("institution", "product", "component", "repository"))
    parts = [
        "<!doctype html><html lang='es-AR'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>OMEGA v2 - " + esc(typ) + "</title>",
        "<style>body{font:15px/1.5 system-ui,Arial;max-width:960px;margin:35px auto;padding:0 20px;color:#182b43}",
        "h1{border-bottom:3px solid #3a3e96;padding-bottom:15px}table{width:100%;border-collapse:collapse}",
        "td,th{text-align:left;border:1px solid #ccd4dd;padding:9px;overflow-wrap:anywhere}",
        ".warning{background:#fff4e3;border-left:4px solid #c97900;padding:14px}",
        "@media print{body{margin:0}h1{break-after:avoid}}</style></head><body>",
        "<h1>OMEGA v2 | Informe " + esc(typ) + "</h1>",
        "<p><strong>BORRADOR NO APROBADO</strong> · " + esc(item["id"]) + "</p>",
        "<p>Contexto: " + esc(context_str) + "</p>",
        "<p>Evaluación: " + esc(item["created"]) + " · Estado: " + esc(item["state"]) + "</p>",
        "<p>Hallazgos únicos: " + esc(item["findings_count"]) + " · Componentes SBOM: " +
        esc(item["components_count"]) + "</p>",
        "<p>Motores con evidencia: " + esc(", ".join(item["engines"]) or "ninguno") + "</p>",
        "<p>Motores sin evidencia: " + esc(", ".join(item["not_evaluated"]) or "ninguno") + "</p>",
    ]
    rows = item.get("findings") or item.get("actions") or []
    if rows:
        parts.append("<h2>Hallazgos y acciones</h2><table><thead><tr>"
                     "<th>Regla</th><th>Severidad</th><th>Ubicación</th><th>Acción</th></tr></thead><tbody>")
        for f in rows:
            parts.append("<tr><td>"+esc(f.get("rule",""))+"</td><td>"+esc(f.get("severity",""))
                         +"</td><td>"+esc(f.get("path",f.get("location","")))+":"+
                         esc(f.get("line") or "")+"</td><td>"+
                         esc(f.get("message",f.get("treatment","Validación pendiente")))+"</td></tr>")
        parts.append("</tbody></table>")
    parts.append("<h2>Limitaciones</h2><div class='warning'><ul>")
    for note in item["limitations"]:
        parts.append("<li>"+esc(note)+"</li>")
    parts.append("</ul></div><p>Para obtener PDF de trabajo, imprimí esta vista. "
                 "No equivale a un documento publicado o aprobado por SAE.</p></body></html>")
    return "".join(parts).encode("utf-8")
