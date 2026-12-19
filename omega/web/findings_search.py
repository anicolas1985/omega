"""Consulta transversal paginada sobre las evidencias recuperadas por el Core."""
from functools import lru_cache
from .. import analisis, data, engines
from .dashboard import alert_order, evidence, repository_key, scoped_runs


@lru_cache(maxsize=64)
def findings(root, eid, signature):
    result=analisis.analyze(eid,enrich=False)
    return result["findings"] if result else []


def origin_control(finding):
    motor = finding["engine"]
    if motor == "checkov":
        framework = finding.get("framework")
        return next((key for key, value in engines.CHECKOV_CHECKS.items()
                     if value == framework), motor)
    capabilities = {
        ("trivy", "SCA"): "sca",
        ("cdxgen", "Licencias"): "licenses",
        ("trivy-fs", "Secretos"): "secrets",
        ("gitleaks", "Secretos"): "gitleaks",
        ("trufflehog", "Secretos"): "trufflehog",
        ("trivy-fs", "IaC"): "iac",
        ("trivy-image", "Imagen"): "image",
        ("semgrep", "SAST"): "sast",
        ("semgrep", "Datos sensibles"): "data-rules",
        ("semgrep", "Flujo de datos"): "dataflow",
    }
    return capabilities.get((motor, finding.get("capability")), motor)


def correlated(items):
    """Agrupa CVE coincidentes dentro de una corrida, conservando cada evidencia."""
    groups = {}
    for item in items:
        key = tuple(item.get(k) for k in ("cve", "package", "installed", "path"))
        if not all(key) or item.get("capability") != "SCA":
            key = (item["id"],)
        groups.setdefault(key, []).append(item)
    for group in groups.values():
        if len({f["engine"] for f in group}) < 2:
            yield from group
        else:
            primary = min(group, key=lambda f: analisis.SEV_ORDER.get(f["severity"], 9))
            yield {**primary, "sources": [
                {k: f.get(k) for k in ("id", "engine", "severity", "rule", "control")} for f in group
            ]}


def search(query):
    term=query.get("q",[""])[0].strip().casefold()[:180]
    eid=query.get("run",[""])[0]
    fid=query.get("finding",[""])[0]
    offset=max(0,int(query.get("offset",["0"])[0]))
    current = query.get("current") == ["1"] and not eid
    if not term and not eid and not current:
        return {"items": [], "total": 0}
    filters = {k: query[k][0] for k in ("scope", "from", "to") if query.get(k)}
    filters.update(production=query.get("production") == ["1"], ids=query.get("ids", []))
    rows, signatures, _, _ = scoped_runs(filters)
    if eid:
        rows = [r for r in rows if r["id"] == eid]
        # Una sola evaluación: el análisis completo trae el plazo de remediación de cada hallazgo.
        documents = ((r, (analisis.analyze(r["id"]) or {}).get("findings", [])) for r in rows if signatures[r["id"]])
    elif current:
        documents = ((r, doc["findings"]) for r, doc in evidence(rows, signatures))
    else:
        documents = ((r, findings(str(data.ROOT), r["id"], signatures[r["id"]]))
                     for r in rows if signatures[r["id"]])
    items = []
    seen = set()
    for row, candidates in documents:
        key = (repository_key(row), row["branch"] or "")
        if current and key in seen:
            continue
        seen.add(key)
        candidates = [{**f, "control": origin_control(f)} for f in candidates]
        analisis.prioritize(candidates)
        if not fid and query.get("group") == ["1"]:
            candidates = correlated(candidates)
        for f in candidates:
            if fid and f["id"]!=fid:
                continue
            fields=[f.get(k) for k in ("id","cve","rule","message","path","package","engine")]
            fields.extend(source["engine"] for source in f.get("sources", []))
            fields.extend([row["product"],row["repository"] or row["source_name"],row["branch"]])
            if term and not any(term in str(v).casefold() for v in fields if v):
                continue
            item = {**f, "run":row["id"], "product":row["product"], "branch":row["branch"],
                    "repository":row["repository"] or row["source_name"],
                    "repository_id":row["repository_id"] if "repository_id" in row.keys() else None}
            if any(query.get(k, [""])[0] and query[k][0] != item.get(field)
                   for k, field in (("severity","severity"), ("priority","priority"),
                                    ("product","product"), ("repo","repository"))):
                continue
            engine = query.get("engine", [""])[0]
            if engine and engine != f["engine"] and not any(s["engine"] == engine for s in f.get("sources", [])):
                continue
            if query.get("kev") == ["1"] and not f.get("en_kev"):
                continue
            items.append(item)
    items.sort(key=alert_order)
    return {"items":items[offset:offset+30],"total":len(items)}
