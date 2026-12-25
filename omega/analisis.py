"""Análisis de una evaluación: hallazgos normalizados, prioridad, riesgo y controles.

Es la parte que usan DefectDojo, el tablero, la búsqueda de hallazgos y la vista de arquitectura.
No depende de los informes: esa capa vive en reporting.py.
"""
from __future__ import annotations

import hashlib
import json
import re

from . import catalog, data, engines, excepciones, licencias, plazos, reglas_estado

SEVERITIES = {"error": "alta", "warning": "media", "note": "informativa",
              "none": "informativa"}


FAMILIA_LLM = "IA / Prompts"


def _capacidad_semgrep(rule: str) -> str:
    """Capacidad de un hallazgo de Semgrep según el id de su regla."""
    if "banco." in rule:
        return "Datos sensibles"
    if "omega-csharp-flujo-" in rule or "omega-flujo-" in rule:
        return "Flujo de datos"
    return "SAST"


def _motores_del_resultado(item: dict, motor: str, passes: object) -> list:
    """Motores que vieron un resultado SARIF. Un motor solo: el suyo. El SARIF unido de la imagen anterior de Semgrep
    (con `omegaPasadas`) atribuye cada resultado con `omegaEngines`; si falta, queda sin atribucion."""
    atribuidos = [n for n in (item.get("properties") or {}).get("omegaEngines", []) if n in ("semgrep", "opengrep")]
    if atribuidos:
        return atribuidos
    return ["semgrep/opengrep (sin atribución)"] if isinstance(passes, dict) else [motor]


def analyze(eid: str, enrich: bool = True, baseline_branch: str | None = None) -> dict | None:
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
    skipped = {}  # Motor -> motivo: corrió y no tenía qué analizar (openapi sin especificación, §7).
    dast = None
    resolutor = None  # estados de las reglas SAST al crear la evaluación (reglas_estado); se lee al primer SARIF
    deshabilitadas: dict[str, int] = {}
    for motor in available:
        try:
            artifact = json.loads(data.artifact_bytes(eid, motor))
        except (ValueError, OSError, json.JSONDecodeError):
            issues.append("Artefacto " + motor + " no legible")
            continue
        if motor == "dast":
            # La compuerta solo usa el artefacto con huella verificada, nunca la carga manual.
            from . import validaciones_dinamicas as vd
            try:
                vd.validar(artifact)
            except ValueError:
                issues.append("DAST con resultados inválidos")
                continue
            dast = vd.metricas(vd.resumen(artifact["resultados"]))
            st = artifact.get("schemathesis") if isinstance(artifact.get("schemathesis"), dict) else {}
            if isinstance(st.get("skipped"), str):
                skipped["schemathesis"] = st["skipped"][:200]
            if isinstance(st.get("error"), str):
                issues.append("schemathesis: " + st["error"][:200])
            for f in (st.get("findings") or [])[:500]:
                if isinstance(f, dict):
                    add_finding(findings, seen, "schemathesis", "OpenAPI", str(f.get("rule") or "schemathesis")[:120],
                                {"media": "MEDIUM", "baja": "LOW"}.get(f.get("severity"), "LOW"),
                                # La operación va en la ruta: el mismo chequeo en dos operaciones son dos hallazgos.
                                (str(f.get("path") or "") + "#" + str(f.get("operation") or ""))[:300], None,
                                str(f.get("message") or "")[:300])
        validated.add(motor)
        if motor in ("semgrep", "opengrep"):
            # El estado de cada motor es el de su ejecucion. Solo la evidencia historica de la imagen anterior de
            # Semgrep (SARIF unido de dos pasadas) trae `omegaPasadas`; mientras exista se sigue leyendo.
            first_run = (artifact.get("runs") or [{}])[0]
            passes = first_run.get("properties", {}).get("omegaPasadas") if isinstance(first_run, dict) else None
            if motor == "semgrep" and isinstance(passes, dict):
                for name in ("semgrep", "opengrep"):
                    if passes.get(name) != "ok":
                        issues.append(name + ": pasada " + str(passes.get(name, "sin evidencia")))
            if resolutor is None:
                with data.connect() as con:
                    resolutor = reglas_estado.de_evaluacion(con, eid)
            for run in artifact.get("runs", []):
                if not isinstance(run, dict):
                    continue
                rules_help = {}
                rules_level = {}
                rules_cwe = {}
                rules_low = set()
                for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []:
                    if isinstance(r, dict) and r.get("id"):
                        h = r.get("help") or r.get("fullDescription") or {}
                        rules_help[r["id"]] = str(h.get("text", "") if isinstance(h, dict) else h)[:800]
                        # Semgrep puede dejar el nivel solo en la regla y no en cada resultado.
                        config_level = r.get("defaultConfiguration")
                        if isinstance(config_level, dict) and config_level.get("level"):
                            rules_level[r["id"]] = str(config_level["level"])
                        # `metadata.confidence: LOW` de la regla llega como la etiqueta "LOW CONFIDENCE".
                        properties = r.get("properties")
                        if isinstance(properties, dict):
                            if "LOW CONFIDENCE" in (properties.get("tags") or []):
                                rules_low.add(r["id"])
                            cwe = _extraer_cwe(properties.get("cwe"), properties.get("tags"))
                            if cwe:
                                rules_cwe[r["id"]] = cwe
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
                    # Primero el nivel del resultado; si falta, el de su regla; si tampoco, "warning" como siempre.
                    level = str(item.get("level") or rules_level.get(item.get("ruleId")) or "warning").lower()[:30]
                    msg = item.get("message")
                    message = str(msg.get("text", "") if isinstance(msg, dict) else (msg or ""))[:500]
                    columna = region.get("startColumn") if isinstance(region, dict) else None
                    columna = columna if isinstance(columna, int) and columna > 0 else 0
                    # La columna distingue dos sumideros de la misma regla en una línea; el repetido exacto se descarta.
                    identity = "\x00".join((motor, rule, path, str(line or ""), str(columna)))
                    fid = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
                    if fid in seen:
                        continue
                    seen.add(fid)
                    resuelta = resolutor.de(str(item.get("ruleId") or ""))
                    if resuelta and resuelta[1] == "deshabilitada":
                        # Regla apagada en la biblioteca: el hallazgo se descarta (no cuenta ni llega al gate) y queda
                        # el conteo para trazabilidad.
                        deshabilitadas[resuelta[0]["id"]] = deshabilitadas.get(resuelta[0]["id"], 0) + 1
                        continue
                    finding = {"id": fid, "engine": motor, "capability": _capacidad_semgrep(rule), "rule": rule,
                               "remediation": rules_help.get(rule, ""),
                               "severity": SEVERITIES.get(level, "indeterminada"),
                               "priority": "pendiente_contexto",
                               "path": path, "line": line, "message": message,
                               "motores": _motores_del_resultado(item, motor, passes)}
                    if resuelta and resuelta[1] == "bloqueante":
                        if resuelta[2]:
                            finding["severity"] = resuelta[2]
                        finding["regla_bloqueante"] = True  # el gate OPA rechaza la evaluación (policies/omega_gate.rego)
                        finding["estado_regla"] = "bloqueante"
                    if columna:
                        finding["_columna"] = columna  # Solo para ordenar; `_identidad_estable` lo quita.
                    if item.get("ruleId") in rules_low:
                        finding["confianza"] = "baja"  # Solo se agrega cuando la regla es una heurística.
                    if rule in rules_cwe:
                        finding["cwe"] = rules_cwe[rule]
                    if "omega-llm-" in rule:
                        finding["familia"] = FAMILIA_LLM  # Reglas de aplicaciones con LLM (motores/opengrep/reglas-llm).
                    findings.append(finding)
        elif motor in ("trivy", "trivy-image"):
            capability = "SCA" if motor == "trivy" else "Imagen"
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
                        "id": fid, "engine": motor, "capability": capability, "rule": rule,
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
            if isinstance(artifact.get("skipped"), str):
                skipped[motor] = artifact["skipped"][:200]
            if artifact.get("truncated"):
                issues.append(motor + ": análisis parcial por límite de entrada o resultados")
            if motor == "gitleaks" and artifact.get("history") != "completo":
                issues.append("Gitleaks sin historial de Git: " + (
                    "la imagen del motor no trae git" if artifact.get("history") == "sin_binario_git"
                    else "la fuente no incluye la carpeta .git") + "; solo se revisaron los archivos actuales")
            for f in artifact["findings"]:
                identity = json.dumps([motor,f["rule"],f["path"],f["line"],f.get("package"),f.get("installed")]
                                      + ([f["commit"]] if f.get("commit") else []))
                fid = hashlib.sha256(identity.encode()).hexdigest()[:24]
                if fid not in seen:
                    seen.add(fid)
                    finding_cap = capability
                    if motor == "checkov" and (f.get("framework") == "secrets" or checkov_caps == {"Secretos"}):
                        finding_cap = "Secretos"
                    findings.append({**f,"id":fid,"engine":motor,"capability":finding_cap,"priority":"pendiente_contexto"})
        elif motor == "cdxgen":
            if "licenses" in (evaluation.get("checks") or []):
                infracciones, sin_licencia = licencias.evaluar(artifact)
                for item in infracciones:
                    add_finding(findings, seen, motor, "Licencias", "licencia/" + item["license"][:120], "HIGH",
                                item["purl"] or item["package"], None,
                                item["package"] + " " + item["installed"] + " · licencia " + item["license"],
                                package=item["package"], installed=item["installed"],
                                remediation="La licencia está prohibida por la política de OMEGA: reemplazar el "
                                            "componente o pedir una excepción aprobada.")
                if sin_licencia:
                    issues.append(f"Licencias: {sin_licencia} componentes sin licencia declarada en el SBOM "
                                  "(cdxgen no consulta registros sin red)")
            for component in artifact.get("components", []):
                if not isinstance(component, dict):
                    continue
                components.add((str(component.get("name") or "")[:180],
                                str(component.get("version") or "")[:100],
                                str(component.get("type") or "")[:40]))
    _controles_fallidos(evaluation, validated, findings)
    curls_sin_aprobar = _hallazgos_curls(eid, findings, seen, issues)
    _identidad_estable(findings)
    findings = unir_sca(findings)
    findings = unir_secretos(findings)
    findings = unir_sast(findings)
    # Excepciones aprobadas (con vencimiento) quitan el hallazgo del riesgo; siguen listados, marcados.
    activos = excepciones.aplicar(findings, evaluation.get("repository_id"))
    for f in findings:
        f.pop("_id_anterior", None)
    intel = prioritize(findings) if enrich else {"kev": None, "epss": None, "enabled": False}
    previous = previous_ids(evaluation, baseline_branch=baseline_branch) if enrich else None
    for f in findings:
        f["nuevo"] = previous is not None and f["id"] not in previous
    seguimiento, metricas = plazos.seguir(evaluation, validated, findings) if enrich else (None, None)
    missing = sorted(set(evaluation.get("motors",data.enabled_motors())) - validated)
    coverage = {}
    for capability, motors in engines.coverage_plan().items():
        if capability == "Datos sensibles" and "data-rules" in (evaluation.get("checks") or []):
            motors = list(dict.fromkeys([*motors,"semgrep"]))
        if capability == "Licencias" and "licenses" in (evaluation.get("checks") or []):
            motors = list(dict.fromkeys([*motors,"cdxgen"]))
        if capability == "Flujo de datos" and "dataflow" in (evaluation.get("checks") or []):
            motors = list(dict.fromkeys([*motors,"semgrep"]))
        if capability == "Secretos" and "checkov" in evaluation.get("motors", []) and "checkov-secrets" in (evaluation.get("checks") or []):
            motors = list(dict.fromkeys([*motors, "checkov"]))
        with_evidence = [m for m in motors if m in validated and capability in
                         (checkov_caps if m == "checkov" else engines.capabilities_for(m, evaluation.get("checks")))]
        estado = "sin_cobertura" if not motors else ("cubierta" if with_evidence else "sin_evidencia")
        if with_evidence and all(m in skipped for m in with_evidence):
            estado = "skipped"
        coverage[capability] = {"motores": motors, "estado": estado}
    context = catalog.lineage(evaluation["repository_id"]) if evaluation.get("repository_id") else None
    artefactos_completos = not missing and evaluation["state"] == "succeeded" and not issues
    if curls_sin_aprobar is not None:
        coverage["Pruebas HTTP ad-hoc"] = {"motores": ["curls"], "estado": "sin_evidencia" if curls_sin_aprobar else "cubierta"}
    status = "completa" if artefactos_completos and dast is None and not curls_sin_aprobar else "parcial"
    if dast is not None:
        c = dast["cobertura"]
        coverage["DAST"] = {"motores": ["dast"], "estado": "experimental" if c["con_veredicto"] else "sin_evidencia"}
        detalle = (f"{c['con_veredicto']} de {c['aplicables']} resultados aplicables con veredicto. "
                   f"Pendientes {c['pendientes']}." if c["aplicables"] else "Sin resultados aplicables.")
        issues.append(f"Motor DAST experimental. Confirmados por el motor {dast['resumen']['validado']}. "
                      f"{detalle} No acredita cobertura de toda la aplicación.")
    return {"id": eid, "created": evaluation["created"], "state": evaluation["state"],
            "artefactos_completos": artefactos_completos,
            "curls_no_ejecutadas": curls_sin_aprobar or 0,
            "dast_motor": dast, "status": status, "context": context, "branch": evaluation.get("branch"),
            "source_name": evaluation.get("source_name"), "engines": sorted(validated),
            "not_evaluated": missing, "artifacts": evaluation["artifacts"], "coverage": coverage,
            "findings": sorted(findings, key=lambda x: (PRIORITIES.index(x["priority"]) if x["priority"] in PRIORITIES else 9,
                                                        SEV_ORDER.get(x["severity"], 9), x["rule"], x["path"])),
            "priority_counts": {p: sum(f["priority"] == p for f in activos) for p in PRIORITIES},
            "risk_level": risk_level(activos), "risk_reason": risk_reason(activos),
            "intelligence": intel, "previous_evaluation": previous is not None,
            **origen(evaluation.get("input_id")), **huella_de_fuente(evaluation.get("input_id")),
            "tools": tool_versions(evaluation),
            "new_findings": sum(f["nuevo"] for f in findings), "plazos": seguimiento, "metricas": metricas,
            "reglas_deshabilitadas": dict(sorted(deshabilitadas.items())),
            "findings_count": len(findings), "components_count": len(components),
            "limitations": [
                "Contenido generado automáticamente desde la evidencia de los motores; la aceptación de riesgo se gestiona en DefectDojo.",
                "La severidad técnica no equivale a prioridad de remediación ni riesgo de negocio.",
                ("Prioridad con KEV (CISA) y EPSS (FIRST) consultados en línea: KEV " + str((intel.get("kev") or {}).get("fetched") or "sin dato")
                 + ", EPSS " + str((intel.get("epss") or {}).get("fetched") or "sin dato") + ".") if intel.get("enabled")
                else "Sin enriquecimiento KEV/EPSS (consulta desactivada o sin dato): la prioridad usa solo severidad y tipo.",
                "Una evaluación es una fotografía fechada: su vigencia cambia con el código y las amenazas.",
                "Sin hallazgos no significa ausencia de vulnerabilidades.",
            ] + ["Capacidad sin cobertura en esta evaluación: " + cap
                 for cap, info in coverage.items() if info["estado"] in ("sin_cobertura", "sin_evidencia")] + issues}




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


def origen(input_id: str | None) -> dict:
    """source_type y alias de la bóveda usados por la fuente (manifest.run.json, §4); nunca la credencial."""
    with data.connect() as con:
        row = con.execute("SELECT source_type, secret_alias FROM input_sources WHERE input_id=?", (input_id,)).fetchone()
    # Un ZIP subido no registra fila: tar.gz, openapi-spec y git* sí (web/source.py y git_source.py).
    return {"source_type": row[0] if row else "zip", "secret_alias_used": row[1] if row else None}


def huella_de_fuente(input_id: str | None) -> dict:
    """Commit resuelto (solo fuentes Git) y SHA-256 del insumo guardado, para la trazabilidad del informe."""
    with data.connect() as con:
        commit = con.execute("SELECT revision FROM input_revisions WHERE input_id=?", (input_id,)).fetchone()
        huella = con.execute("SELECT sha256 FROM inputs WHERE id=?", (input_id,)).fetchone()
    return {"commit": commit[0] if commit else None, "source_sha256": huella[0] if huella else None}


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
            "bases": lock.get("created", "") if motor in ("trivy", "trivy-fs", "trivy-image") and image and image == lock.get("image") else "",
        })
    return versions


def prioritize(findings: list) -> dict:
    from . import inteligencia
    cves = {f["cve"] for f in findings if f.get("cve")}
    try:
        info = inteligencia.detalle(cves)
        status = inteligencia.status()
    except Exception:
        info, status = {}, {"enabled": False, "kev": None, "epss": None}
    for f in findings:
        d = info.get(f.get("cve") or "", {})
        f["en_kev"] = bool(d.get("kev"))
        f["kev_fecha"] = d.get("kev_fecha")
        f["ransomware"] = bool(d.get("ransomware"))
        f["epss"] = d.get("epss")
        f["epss_percentil"] = d.get("epss_percentil")
        if f["en_kev"]:
            f["priority"] = "P0"
        elif f["capability"] == "Secretos" or (f["epss"] is not None and f["epss"] >= inteligencia.UMBRAL_EPSS):
            f["priority"] = "P1"
        elif f["severity"] in ("critica", "alta"):
            # Una heurística de confianza baja pide revisión, pero no compite con lo confirmado.
            f["priority"] = "P3" if f.get("confianza") == "baja" else "P2"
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


def previous_ids(evaluation: dict, baseline_branch: str | None = None) -> set | None:
    """Huellas de la evaluación terminada anterior o de la rama base (para marcar nuevos)."""
    repo = evaluation.get("repository_id")
    if not repo:
        return None
    branch = (baseline_branch or "").strip()
    propia = (evaluation.get("branch") or "").strip()
    with data.connect() as con:
        if branch and branch != propia:
            row = con.execute(
                "SELECT e.id FROM evaluations e "
                "JOIN evaluation_context c ON c.evaluation_id=e.id "
                "JOIN run_labels l ON l.evaluation_id=e.id "
                "WHERE c.repository_id=? AND l.branch=? AND e.id!=? AND e.created<=? "
                "AND e.state='succeeded' ORDER BY e.created DESC LIMIT 1",
                (repo, branch, evaluation["id"], evaluation["created"]),
            ).fetchone()
        elif branch or propia:
            # Misma rama (o sin rama base): la anterior de esa rama, nunca la de otra rama del repositorio.
            row = con.execute(
                "SELECT e.id FROM evaluations e "
                "JOIN evaluation_context c ON c.evaluation_id=e.id "
                "JOIN run_labels l ON l.evaluation_id=e.id "
                "WHERE c.repository_id=? AND l.branch=? AND e.created<? "
                "AND e.state='succeeded' ORDER BY e.created DESC LIMIT 1",
                (repo, branch or propia, evaluation["created"]),
            ).fetchone()
        else:
            row = con.execute(
                "SELECT e.id FROM evaluations e JOIN evaluation_context c ON c.evaluation_id=e.id "
                "WHERE c.repository_id=? AND e.created<? AND e.state='succeeded' "
                "ORDER BY e.created DESC LIMIT 1",
                (repo, evaluation["created"]),
            ).fetchone()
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


CWE_RE = re.compile(r"CWE-\d{1,5}", re.IGNORECASE)
SCA_MOTORES = frozenset({"trivy", "trivy-fs", "osv", "grype"})
SAST_MOTORES = frozenset({"semgrep", "opengrep", "bearer"})


def _normalizar_ruta(path: object) -> str:
    ruta = str(path or "").strip().replace("\\", "/")
    while ruta.startswith("./"):
        ruta = ruta[2:]
    if ruta.startswith("/repo/"):
        ruta = ruta[6:]
    return ruta.lstrip("/")


def _extraer_cwe(*fuentes: object) -> str:
    for fuente in fuentes:
        if isinstance(fuente, (list, tuple)):
            texto = " ".join(str(x) for x in fuente)
        else:
            texto = str(fuente or "")
        m = CWE_RE.search(texto)
        if m:
            return m.group(0).upper()
    return ""


def _hash_clave(prefijo: str, clave: tuple[str, ...]) -> str:
    return hashlib.sha256("\x00".join([prefijo, *clave]).encode("utf-8")).hexdigest()[:24]


def _combinar_grupo(miembros: list[dict], prefijo: str | None, clave: tuple[str, ...]) -> dict:
    """Une un grupo en una fila. El miembro representativo es el más grave; el desempate es por motor,
    regla e id, así que no depende del orden de entrada.

    Con `prefijo` el id sale de la clave del grupo (SCA: depende solo de la dependencia). Sin `prefijo`
    la fila conserva el id estable del representativo (ya calculado por `_identidad_estable`, que no
    depende de la línea): un grupo de un solo miembro queda con exactamente su id, y el de un grupo con
    varios no cambia mientras el representativo sea el mismo.
    """
    miembros.sort(key=lambda m: (SEV_ORDER.get(m.get("severity"), 9), str(m.get("engine") or ""),
                                 str(m.get("rule") or ""), str(m.get("id") or "")))
    fila = dict(miembros[0])
    if prefijo is not None:
        fila["id"] = _hash_clave(prefijo, clave)
    motores = sorted({str(m["engine"]) for m in miembros if m.get("engine")})
    if motores:
        fila["engine"] = motores[0]
        fila["motores"] = motores
    reglas = sorted({str(m["rule"]) for m in miembros if m.get("rule")})
    if len(reglas) > 1:
        fila["reglas"] = reglas
    if any(m.get("regla_bloqueante") for m in miembros):
        fila["regla_bloqueante"], fila["estado_regla"] = True, "bloqueante"  # sobrevive aunque otro miembro represente
    fila["description"] = next((m["description"] for m in miembros if m.get("description")), fila.get("description", ""))
    fila["remediation"] = next((m["remediation"] for m in miembros if m.get("remediation")), fila.get("remediation", ""))
    return fila


def unir_sca(findings: list) -> list:
    """Una fila por dependencia vulnerable (CVE, paquete y versión), sin importar cuántos motores la reportaron.

    La fila conserva la severidad más alta, la lista de motores que la encontraron (`motores`) y las rutas
    donde aparece (`rutas`). Los hallazgos sin paquete no se unen. El id depende solo de la dependencia,
    así que no cambia con el motor ni con el orden de aparición.
    """
    grupos: dict[tuple, list] = {}
    resto = []
    for f in findings:
        if f.get("engine") in SCA_MOTORES and f.get("package"):
            clave = (str(f.get("rule") or ""), str(f["package"]), str(f.get("installed") or ""))
            grupos.setdefault(clave, []).append(f)
        else:
            resto.append(f)
    unidos = []
    for clave, miembros in grupos.items():
        fila = _combinar_grupo(miembros, "sca", clave)
        fila["rutas"] = sorted({m["path"] for m in miembros if m.get("path")})
        fila["path"] = fila["rutas"][0] if fila["rutas"] else fila.get("path", "")
        fila["fixed"] = next((m["fixed"] for m in miembros if m.get("fixed")), "")
        unidos.append(fila)
    return resto + unidos


def _repartir_por_ocurrencia(grupos: dict[tuple, list], propio, orden) -> dict[tuple, list]:
    """Divide cada grupo por número de ocurrencia (desde 0) dentro de lo que tiene en común `propio(f)`.

    Dos motores que ven lo mismo comparten ordinal y se unen; lo que un mismo motor ve más de una vez en
    la ubicación queda con ordinales distintos y no se une. `orden(f)` fija el orden de las ocurrencias y
    no debe depender de la línea.
    """
    salida: dict[tuple, list] = {}
    for clave, miembros in grupos.items():
        vistos: dict[tuple, int] = {}
        for f in sorted(miembros, key=orden):
            k = propio(f)
            salida.setdefault((*clave, str(vistos.get(k, 0))), []).append(f)
            vistos[k] = vistos.get(k, 0) + 1
    return salida


def _regla_sin_motor(f: dict) -> str:
    """Regla en minúsculas y sin el prefijo «motor/» que le pone el adaptador, para ordenar secretos."""
    return str(f.get("rule") or "").split("/", 1)[-1].lower()


def unir_secretos(findings: list) -> list:
    """Una fila por secreto en la misma ubicación (ruta, línea y commit) entre motores distintos.

    Los motores no entregan el valor ni una huella (se pide `--redact`), así que dos secretos de la misma
    línea y commit se distinguen por su ocurrencia dentro de cada motor, ordenada por regla. Nunca se usa
    ni se guarda el valor del secreto. Limitación: dos secretos de la misma regla en la misma línea
    siguen siendo un solo hallazgo, porque el motor entrega una sola fila.
    """
    grupos: dict[tuple, list] = {}
    resto = []
    for f in findings:
        line = f.get("line")
        ruta = _normalizar_ruta(f.get("path"))
        if f.get("capability") == "Secretos" and isinstance(line, int) and line > 0 and ruta:
            clave = (ruta, str(line), str(f.get("commit") or ""))
            grupos.setdefault(clave, []).append(f)
        else:
            resto.append(f)
    subgrupos = _repartir_por_ocurrencia(
        grupos, lambda f: (f.get("engine"),), lambda f: (_regla_sin_motor(f), str(f.get("id") or "")))
    unidos = []
    for clave, miembros in subgrupos.items():
        fila = _combinar_grupo(miembros, None, clave)
        if clave[3] == "0":  # El formato anterior unía todo en una fila: solo la primera hereda su id.
            fila["_id_anterior"] = _hash_clave("secreto", clave[:3])
        unidos.append(fila)
    return resto + unidos


def unir_sast(findings: list) -> list:
    """Una fila cuando distintos motores SAST/flujo coinciden en ruta, línea y CWE."""
    grupos: dict[tuple, list] = {}
    resto = []
    for f in findings:
        line = f.get("line")
        ruta = _normalizar_ruta(f.get("path"))
        cwe = _extraer_cwe(f.get("cwe"), f.get("rule"), f.get("message"))
        if (f.get("engine") in SAST_MOTORES
                and f.get("capability") in ("SAST", "Flujo de datos")
                and isinstance(line, int) and line > 0 and ruta and cwe):
            clave = (ruta, str(line), cwe)
            grupos.setdefault(clave, []).append(f)
        else:
            resto.append(f)
    unidos = []
    subgrupos = _repartir_por_ocurrencia(
        grupos, lambda f: (f.get("engine"), f.get("rule")), lambda f: str(f.get("id") or ""))
    for clave, miembros in subgrupos.items():
        fila = _combinar_grupo(miembros, None, clave)
        if clave[3] == "0":  # El formato anterior unía todo en una fila: solo la primera hereda su id.
            fila["_id_anterior"] = _hash_clave("sast", clave[:3])
        fila["cwe"] = clave[2]
        if any(m.get("familia") for m in miembros):
            fila["familia"] = FAMILIA_LLM  # La fila unida conserva la familia aunque el representativo sea otro motor.
        if any(m.get("capability") == "Flujo de datos" for m in miembros):
            fila["capability"] = "Flujo de datos"
        unidos.append(fila)
    return resto + unidos


def _hallazgos_curls(eid: str, findings: list, seen: set, issues: list) -> int | None:
    """Pruebas curl de la evaluación como hallazgos (regla `curl-prueba`). La identidad sale de prueba, paso y
    aserción, no de lo que respondió el servidor. Devuelve cuántas pruebas dieron error (no se pudieron ejecutar y
    por eso la evaluación queda parcial), o None si no hubo pruebas."""
    from .curls import evaluacion
    resultados = evaluacion.resultados(eid)
    if not resultados:
        return None
    for h in evaluacion.hallazgos(eid):
        antes = len(findings)
        add_finding(findings, seen, "curls", evaluacion.CAPACIDAD, evaluacion.REGLA, "UNKNOWN", h["path"], None,
                    h["mensaje"][:400], captura_hash=h["captura_hash"])
        if len(findings) > antes:
            findings[-1]["severity"] = h["severidad"]
            if h.get("bloqueante"):
                findings[-1]["bloqueante"] = True  # el gate OPA rechaza la evaluación (policies/omega_gate.rego)
                if h.get("error"):
                    findings[-1]["sin_ejecutar"] = True  # bloqueante que no se pudo ejecutar: el gate también rechaza
    errores = sum(r["veredicto"] == "error" for r in resultados)
    if errores:
        issues.append(f"Pruebas HTTP ad-hoc: {errores} pruebas HTTP no pudieron ejecutarse; la cobertura queda incompleta "
                      "y no cuentan como cumplidas (el nivel de riesgo no las incluye)")
    return errores


def _identidad_estable(findings: list) -> None:
    """Identidad sin número de línea: regla + archivo (+ paquete) + orden de aparición.

    Un hallazgo que solo cambia de línea conserva su identificador. Los que repiten regla y archivo
    se distinguen por el orden en que aparecen, de arriba hacia abajo.
    """
    ocurrencia: dict[tuple, int] = {}
    for f in sorted(findings, key=lambda x: (x.get("line") or 0, x.get("_columna") or 0, x["id"])):
        f.pop("_columna", None)
        if f.get("rule") == "control-no-ejecutado":
            continue
        base = (f.get("engine"), f.get("capability"), f.get("rule"), f.get("path"),
                f.get("package"), f.get("installed"))
        ocurrencia[base] = ocurrencia.get(base, 0) + 1
        f["id"] = hashlib.sha256("\x00".join([str(v or "") for v in base] + [str(ocurrencia[base])]).encode("utf-8")).hexdigest()[:24]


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


