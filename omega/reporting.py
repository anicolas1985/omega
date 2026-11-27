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
SEVERITIES = {"error": "alta", "warning": "media", "note": "informativa",
              "none": "informativa"}


def analyze(eid: str, enrich: bool = True) -> dict | None:
    evaluation = data.get(eid)
    if not evaluation:
        return None
    available = sorted(item["motor"] for item in evaluation["artifacts"])
    validated = set()
    checkov_caps = set()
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
        validated.add(motor)
        if motor == "semgrep":
            for run in artifact.get("runs", []):
                if not isinstance(run, dict):
                    continue
                rules_help = {}
                for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []:
                    if isinstance(r, dict) and r.get("id"):
                        h = r.get("help") or r.get("fullDescription") or {}
                        rules_help[r["id"]] = str(h.get("text", "") if isinstance(h, dict) else h)[:800]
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
                    findings.append({"id": fid, "engine": motor, "capability": "Datos sensibles" if "banco." in rule else "SAST", "rule": rule,
                                     "remediation": rules_help.get(rule, ""),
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
                    fixed = str(vuln.get("FixedVersion") or "")[:120]
                    refs = [str(vuln.get("PrimaryURL") or "")] + [str(r) for r in (vuln.get("References") or [])[:3]]
                    findings.append({
                        "id": fid, "engine": motor, "capability": "SCA", "rule": rule,
                        "severity": severity, "priority": "pendiente_contexto",
                        "path": target, "line": None,
                        "cve": rule if CVE_RE.fullmatch(rule) else "",
                        "package": package, "installed": version, "fixed": fixed,
                        "description": str(vuln.get("Description") or "")[:1200],
                        "remediation": ("Actualizar " + package + " de " + version + " a " + fixed + " o posterior."
                                        if fixed else "Sin versión corregida publicada: evaluar mitigación, aislamiento o reemplazo."),
                        "references": [r[:300] for r in refs if r.startswith("https://")][:4],
                        "message": (package + " " + version + " · " +
                                    str(vuln.get("Title") or ""))[:500]})
        elif motor == "trivy-fs":
            for block in artifact.get("Results") or []:
                if not isinstance(block, dict):
                    continue
                target = str(block.get("Target", ""))[:300]
                for secret in block.get("Secrets") or []:
                    if not isinstance(secret, dict):
                        continue
                    # Nunca se copia el valor: solo regla, archivo y línea (Trivy ya enmascara Match/Code).
                    rule = str(secret.get("RuleID") or "secreto")[:160]
                    line = secret.get("StartLine") if isinstance(secret.get("StartLine"), int) else None
                    add_finding(findings, seen, motor, "Secretos", rule, secret.get("Severity"),
                                target, line, str(secret.get("Title") or "Posible secreto expuesto")[:300],
                                remediation="Revocar y rotar la credencial, quitarla del código y del historial de Git, "
                                            "y leerla desde un gestor de secretos.")
                for misconf in block.get("Misconfigurations") or []:
                    if not isinstance(misconf, dict) or misconf.get("Status") != "FAIL":
                        continue
                    cause = misconf.get("CauseMetadata") if isinstance(misconf.get("CauseMetadata"), dict) else {}
                    line = cause.get("StartLine") if isinstance(cause.get("StartLine"), int) else None
                    rule = str(misconf.get("AVDID") or misconf.get("ID") or "IaC")[:160]
                    message = str(misconf.get("Title") or "") + " · " + str(misconf.get("Message") or "")
                    refs = [str(misconf.get("PrimaryURL") or "")] + [str(r) for r in (misconf.get("References") or [])[:2]]
                    add_finding(findings, seen, motor, "IaC", rule, misconf.get("Severity"),
                                target, line, message[:500],
                                description=str(misconf.get("Description") or "")[:1200],
                                resource=str(cause.get("Resource") or "")[:160],
                                remediation=str(misconf.get("Resolution") or "")[:600],
                                references=[r[:300] for r in refs if r.startswith("https://")][:3])
        elif motor in engines.extended.CATALOG:
            capability = engines.extended.CATALOG[motor][1]
            if motor == "checkov":
                selected = evaluation.get("checks") or []
                expected = {engines.CHECKOV_CHECKS[c] for c in selected if c in engines.CHECKOV_CHECKS}
                observed = set(artifact.get("frameworks") or [])
                checkov_caps = {"Secretos" if framework == "secrets" else "IaC" for framework in observed}
                if not expected and not observed:
                    checkov_caps = {"IaC"}  # Receta histórica de infraestructura.
                if expected - observed:
                    issues.append("Checkov sin evidencia de: " + ", ".join(sorted(expected - observed)))
            if artifact.get("truncated"):
                issues.append(motor + ": análisis parcial por límite de entrada o resultados")
            for f in artifact["findings"]:
                identity = json.dumps([motor,f["rule"],f["path"],f["line"],f.get("package"),f.get("installed")])
                fid = hashlib.sha256(identity.encode()).hexdigest()[:24]
                if fid not in seen:
                    seen.add(fid)
                    finding_cap = capability
                    if motor == "checkov" and (f.get("framework") == "secrets" or checkov_caps == {"Secretos"}):
                        finding_cap = "Secretos"
                    findings.append({**f,"id":fid,"engine":motor,"capability":finding_cap,"priority":"pendiente_contexto"})
        elif motor == "cdxgen":
            for component in artifact.get("components", []):
                if not isinstance(component, dict):
                    continue
                components.add((str(component.get("name") or "")[:180],
                                str(component.get("version") or "")[:100],
                                str(component.get("type") or "")[:40]))
    _controles_fallidos(evaluation, validated, findings)
    _identidad_estable(findings)
    for fid, huella in excepciones.huellas(eid, findings).items():
        for f in findings:
            if f["id"] == fid:
                f["huella"] = huella
    exceptuados = excepciones.aplicar(evaluation.get("repository_id"), findings)
    activos = [f for f in findings if not f.get("exceptuado")]
    intel = prioritize(findings) if enrich else {"kev": None, "epss": None, "enabled": False}
    previous = previous_ids(evaluation) if enrich else None
    for f in findings:
        f["nuevo"] = previous is not None and f["id"] not in previous
    missing = sorted(set(evaluation.get("motors",data.enabled_motors())) - validated)
    coverage = {}
    for capability, motors in engines.coverage_plan().items():
        if capability == "Datos sensibles" and "data-rules" in (evaluation.get("checks") or []):
            motors = list(dict.fromkeys([*motors,"semgrep"]))
        if capability == "Secretos" and "checkov" in evaluation.get("motors", []) and "checkov-secrets" in (evaluation.get("checks") or []):
            motors = list(dict.fromkeys([*motors, "checkov"]))
        with_evidence = [m for m in motors if m in validated and capability in
                         (checkov_caps if m == "checkov" else engines.capabilities_for(m, evaluation.get("checks")))]
        coverage[capability] = {
            "motores": motors,
            "estado": "sin_cobertura" if not motors else ("cubierta" if with_evidence else "sin_evidencia")}
    context = catalog.lineage(evaluation["repository_id"]) if evaluation.get("repository_id") else None
    status = "parcial" if missing or evaluation["state"] != "succeeded" or issues else "completa"
    return {"id": eid, "created": evaluation["created"], "state": evaluation["state"],
            "status": status, "context": context, "branch": evaluation.get("branch"),
            "source_name": evaluation.get("source_name"), "engines": sorted(validated),
            "not_evaluated": missing, "artifacts": evaluation["artifacts"], "coverage": coverage,
            "findings": sorted(findings, key=lambda x: (PRIORITIES.index(x["priority"]) if x["priority"] in PRIORITIES else 9,
                                                        SEV_ORDER.get(x["severity"], 9), x["rule"], x["path"])),
            "priority_counts": {p: sum(f["priority"] == p for f in activos) for p in PRIORITIES},
            "risk_level": risk_level(activos), "risk_reason": risk_reason(activos),
            "exceptuados": exceptuados,
            "intelligence": intel, "previous_evaluation": previous is not None,
            "tools": tool_versions(evaluation),
            "new_findings": sum(f["nuevo"] for f in findings),
            "findings_count": len(findings), "components_count": len(components),
            "limitations": [
                "Contenido generado automáticamente desde la evidencia de los motores; el estado editorial SAE figura en el encabezado.",
                "La severidad técnica no equivale a prioridad de remediación ni riesgo de negocio.",
                ("Prioridad con KEV (CISA) y EPSS (FIRST) consultados en línea: KEV " + str((intel.get("kev") or {}).get("fetched") or "sin dato")
                 + ", EPSS " + str((intel.get("epss") or {}).get("fetched") or "sin dato") + ".") if intel.get("enabled")
                else "Sin enriquecimiento KEV/EPSS (consulta desactivada o sin dato): la prioridad usa solo severidad y tipo.",
                "Una evaluación es una fotografía fechada: su vigencia cambia con el código y las amenazas.",
                "Sin hallazgos no significa ausencia de vulnerabilidades.",
            ] + ["Capacidad sin cobertura en esta evaluación: " + cap
                 for cap, info in coverage.items() if info["estado"] != "cubierta"] + issues}


CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
PRIORITIES = ("P0", "P1", "P2", "P3", "P4")
SEV_ORDER = {"critica": 0, "alta": 1, "media": 2, "baja": 3, "informativa": 4, "indeterminada": 5}
PRIORITY_RULES = [("P0", "CVE en el catálogo KEV de CISA: se explota activamente, sea cual sea su severidad"),
                  ("P1", "Secreto expuesto, o EPSS de 10 % o más"),
                  ("P2", "Severidad crítica o alta"),
                  ("P3", "Severidad media"),
                  ("P4", "Severidad baja, informativa o indeterminada")]
RISK_RULES = [("Crítico", "Hay al menos un P0"), ("Alto", "Hay P1 o severidad crítica"),
              ("Medio", "Hay severidad alta o media"), ("Bajo", "Solo baja o informativa; no implica ausencia de riesgo")]


def tool_versions(evaluation: dict) -> list[dict]:
    """Imagen exacta (digest) de cada motor y estado de su ejecución en esta evaluación."""
    scans = {t["motor"]: t for t in evaluation.get("tasks", []) if t["stage"] == "scan"}
    lock = engines.manifest().get("trivy") or {}
    versions = []
    for motor in evaluation.get("motors", list(scans)):
        task = scans.get(motor, {})
        details = task.get("execution_details") or {}
        image = details.get("image")
        versions.append({
            "motor": motor, "label": engines.CONTRACTS[motor]["label"],
            "capabilities": engines.capabilities_for(motor, evaluation.get("checks")),
            "image": image or "Sin digest registrado",
            "estado": " · ".join(x for x in (
                task.get("state", "sin ejecución registrada"),
                f"código de salida {task['exit_code']}" if task.get("state") in FALLOS and task.get("exit_code") is not None else "",
                str(task.get("detail") or "") if task.get("state") in FALLOS else "") if x),
            "bases": lock.get("created", "") if motor in ("trivy", "trivy-fs") and image and image == lock.get("image") else "",
        })
    return versions


def prioritize(findings: list) -> dict:
    from . import inteligencia
    cves = {f["cve"] for f in findings if f.get("cve")}
    try:
        kev, epss = inteligencia.lookup(cves)
        status = inteligencia.status()
    except Exception:
        kev, epss, status = set(), {}, {"enabled": False, "kev": None, "epss": None}
    for f in findings:
        f["en_kev"] = bool(f.get("cve")) and f["cve"] in kev
        f["epss"] = epss.get(f.get("cve", ""))
        if f["en_kev"]:
            f["priority"] = "P0"
        elif f["capability"] == "Secretos" or (f["epss"] is not None and f["epss"] >= inteligencia.UMBRAL_EPSS):
            f["priority"] = "P1"
        elif f["severity"] in ("critica", "alta"):
            f["priority"] = "P2"
        elif f["severity"] == "media":
            f["priority"] = "P3"
        else:
            f["priority"] = "P4"
    return status


def risk_level(findings: list) -> str:
    if any(f["priority"] == "P0" for f in findings):
        return "Crítico"
    if any(f["priority"] == "P1" or f["severity"] == "critica" for f in findings):
        return "Alto"
    if any(f["severity"] in ("alta", "media") for f in findings):
        return "Medio"
    return "Bajo"


def risk_reason(findings: list) -> str:
    kev = sum(f["priority"] == "P0" for f in findings)
    secrets = sum(f["capability"] == "Secretos" for f in findings)
    epss = sum(f["priority"] == "P1" and f["capability"] != "Secretos" for f in findings)
    critical = sum(f["severity"] == "critica" for f in findings)
    parts = [p for p in (f"{kev} explotada(s) activamente (KEV)" if kev else "",
                         f"{secrets} secreto(s) expuesto(s)" if secrets else "",
                         f"{epss} con EPSS ≥ 10 %" if epss else "",
                         f"{critical} de severidad crítica" if critical else "") if p]
    if parts:
        return "; ".join(parts)
    other = sum(f["severity"] in ("alta", "media") for f in findings)
    return f"{other} de severidad alta o media" if other else "Sin hallazgos relevantes en lo evaluado"


def previous_ids(evaluation: dict) -> set | None:
    """Huellas de la evaluación terminada anterior del mismo repositorio (para marcar nuevos)."""
    repo = evaluation.get("repository_id")
    if not repo:
        return None
    with data.connect() as con:
        row = con.execute("SELECT e.id FROM evaluations e JOIN evaluation_context c ON c.evaluation_id=e.id "
                          "WHERE c.repository_id=? AND e.created<? AND e.state IN ('succeeded','partial') "
                          "ORDER BY e.created DESC LIMIT 1", (repo, evaluation["created"])).fetchone()
    if not row:
        return None
    before = analyze(row["id"], enrich=False)
    return {f["id"] for f in (before or {}).get("findings", [])}


FALLOS = {"failed": "falló", "timed_out": "superó el tiempo límite", "blocked": "bloqueado por la política",
          "cancelled": "cancelado", "interrupted": "interrumpido", "cleanup_failed": "falló la limpieza"}
ACTIVAS = {"queued", "running", "cancelling"}


def _controles_fallidos(evaluation: dict, validated: set, findings: list) -> None:
    """Cada herramienta seleccionada que no entregó evidencia queda como hallazgo, con su causa."""
    causas: dict[str, str] = {}
    for task in evaluation.get("tasks") or []:
        estado = task.get("state")
        if estado in FALLOS:
            texto = FALLOS[estado] + (" · " + str(task.get("detail")) if task.get("detail") else "")
            salida = f" · código de salida {task['exit_code']}" if task.get("exit_code") is not None else ""
            causas.setdefault(task.get("motor"), task.get("stage", "") + ": " + texto + salida)
    terminada = evaluation.get("state") not in ACTIVAS
    con_tarea = {task.get("motor") for task in evaluation.get("tasks") or []}
    for motor in sorted((set(evaluation.get("motors", [])) & con_tarea) - validated):
        causa = causas.get(motor) or ("sin evidencia al terminar la evaluación" if terminada else "")
        if not causa:
            continue  # Todavía en curso: no es un fallo.
        pedidas = (evaluation.get("functions") or {}).get(motor) or []
        funcion = " (" + "; ".join(pedidas) + ")" if pedidas else ""
        identidad = "\x00".join((motor, "control-no-ejecutado"))
        findings.append({"id": hashlib.sha256(identidad.encode("utf-8")).hexdigest()[:24], "engine": motor,
                         "capability": "Control no ejecutado", "rule": "control-no-ejecutado",
                         "severity": "alta", "priority": "pendiente_contexto", "path": "", "line": None,
                         "message": motor + funcion + ": " + causa[:400],
                         "remediation": "Revisar el diagnóstico de la ejecución, corregir la causa y repetir la evaluación."})


def _identidad_estable(findings: list) -> None:
    """Identidad sin número de línea: regla + archivo (+ paquete) + orden de aparición.

    Un hallazgo que solo cambia de línea conserva su identificador. Los que repiten regla y archivo
    se distinguen por el orden en que aparecen, de arriba hacia abajo.
    """
    ocurrencia: dict[tuple, int] = {}
    for f in sorted(findings, key=lambda x: (x.get("line") or 0, x["id"])):
        if f.get("rule") == "control-no-ejecutado":
            continue
        base = (f.get("engine"), f.get("capability"), f.get("rule"), f.get("path"),
                f.get("package"), f.get("installed"))
        ocurrencia[base] = ocurrencia.get(base, 0) + 1
        f["id"] = hashlib.sha256("\x00".join([str(v or "") for v in base] + [str(ocurrencia[base])]).encode("utf-8")).hexdigest()[:24]


def huella_de(eid: str, repository_id: str, finding_id: str) -> str | None:
    """Huella de un hallazgo de esta evaluación, si pertenece al repositorio y el ZIP todavía está."""
    evaluation = data.get(eid)
    if not evaluation or evaluation.get("repository_id") != repository_id:
        return None
    result = analyze(eid, enrich=False)
    return next((f.get("huella") for f in (result or {}).get("findings", []) if f.get("id") == finding_id), None)


def _fragmentos(eid: str, findings: list) -> dict:
    """Fragmentos de código ya tapados, guardados en el informe: el ZIP se borra después."""
    try:
        from .web import report as vista
        from .web.informe import estructura
        with data.open_input(eid) as archive:
            return estructura.fragmentos(archive, [vista.finding(f) for f in findings])
    except (OSError, ValueError, KeyError):
        return {}


TRIVY_SEVERITY = {"CRITICAL": "critica", "HIGH": "alta", "MEDIUM": "media", "LOW": "baja",
                  "UNKNOWN": "indeterminada"}


def add_finding(findings: list, seen: set, motor: str, capability: str, rule: str, severity: object,
                path: str, line: int | None, message: str, **extra) -> None:
    identity = "\x00".join((motor, capability, rule, path, str(line or "")))
    fid = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
    if fid in seen:
        return
    seen.add(fid)
    findings.append({"id": fid, "engine": motor, "capability": capability, "rule": rule,
                     "severity": TRIVY_SEVERITY.get(str(severity or "UNKNOWN").upper(), "indeterminada"),
                     "priority": "pendiente_contexto", "path": path, "line": line, "message": message, **extra})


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
