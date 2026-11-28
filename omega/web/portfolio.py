"""Última evidencia válida por repositorio y motor sobre su rama productiva declarada."""
import json
from datetime import datetime, timedelta, timezone
from .. import engines, catalog, data, reporting
from ..errores import EntradaInvalida

def overview(scope, days=30):
    if days not in (7, 30, 90):
        raise EntradaInvalida("Período inválido")
    now = datetime.now(timezone.utc)
    dates = [now - timedelta(days=round(days * i / 5)) for i in reversed(range(6))]
    series = [{"date":d.date().isoformat(), "counts":{}, "lanes":0} for d in dates]
    snapshots = [set() for _ in dates]
    nodes = {n["id"]: n for n in catalog.nodes()}
    collections = {c["id"]: c for c in catalog.portfolios()}
    branches = catalog.production_branches()
    group = collections.get(scope)
    if scope and not group and nodes.get(scope, {}).get("kind") != "product":
        raise EntradaInvalida("Alcance desconocido")
    repositories = {}
    for repo in nodes.values():
        if repo["kind"] != "repository":
            continue
        component = nodes[repo["parent_id"]]
        product = nodes[component["parent_id"]]
        if scope and (repo["id"] not in group["repositories"] if group else product["id"] != scope):
            continue
        repositories[repo["id"]] = {"id": repo["id"], "name": repo["name"], "product": product["name"],
            "component": component["name"], "component_id": component["id"], "branch": branches.get(repo["id"], ""), "evidence": {}}
    findings = []
    latest_lanes = set()
    with data.connect() as con:
        rows = con.execute("""SELECT e.id,e.created,e.repository_id,a.motor,c.checks,a.created AS collected FROM evaluation_display e
            JOIN production_branches b ON b.repo_id=e.repository_id AND b.branch=e.branch AND b.branch!=''
            JOIN artifacts a ON a.evaluation_id=e.id
            LEFT JOIN run_checks c ON c.evaluation_id=e.id
            WHERE e.state IN ('partial','succeeded') ORDER BY a.created DESC,e.id DESC,a.motor""")
        current = doc = None
        for row in rows:
            repo = repositories.get(row["repository_id"])
            motor = row["motor"]
            if not repo:
                continue
            checks = json.loads(row["checks"]) if row["checks"] else None
            collected = datetime.fromisoformat(row["collected"])
            for capability in engines.capabilities_for(motor, checks):
                lane = (repo["id"],motor,capability)
                eligible = [i for i,date in enumerate(dates) if collected <= date and lane not in snapshots[i]]
                if lane in latest_lanes and not eligible:
                    continue
                if current != row["id"]:
                    current = row["id"]
                    doc = reporting.analyze(current, enrich=False)
                if not doc or motor not in doc["engines"]:
                    continue
                subset = [f for f in doc["findings"] if f["engine"] == motor and f["capability"] == capability]
                for i in eligible:
                    snapshots[i].add(lane)
                    point = series[i]
                    point["lanes"] += 1
                    for f in subset:
                        sev = f["severity"]
                        point["counts"][sev] = point["counts"].get(sev,0) + 1
                if lane not in latest_lanes:
                    latest_lanes.add(lane)
                    repo["evidence"].setdefault(motor, {"date":row["created"], "run":current})
                    findings.extend({**f,"repo":repo["id"],"run":current,"date":row["created"]} for f in subset)
    reporting.prioritize(findings)
    findings.sort(key=lambda f:(f["priority"], reporting.SEV_ORDER.get(f["severity"],9), f["rule"], f["path"]))
    components = {r["component_id"] for r in repositories.values()} if group else {
        n["id"] for n in nodes.values() if n["kind"] == "component" and (not scope or n["parent_id"] == scope)}
    return {"series":series,"components_total":len(components),"repositories":list(repositories.values()), "findings_count":len(findings),
            "critical":sum(f["severity"]=="critica" for f in findings),
            "high":sum(f["severity"]=="alta" for f in findings), "top":findings[:10]}
