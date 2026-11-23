"""Última evidencia válida por repositorio y motor sobre su rama productiva declarada."""
from .. import catalog, data, reporting

def overview(scope):
    nodes = {n["id"]: n for n in catalog.nodes()}
    collections = {c["id"]: c for c in catalog.portfolios()}
    branches = catalog.production_branches()
    group = collections.get(scope)
    if scope and not group and nodes.get(scope, {}).get("kind") != "product":
        raise ValueError("Alcance desconocido")
    repositories = {}
    for repo in nodes.values():
        if repo["kind"] != "repository":
            continue
        component = nodes[repo["parent_id"]]
        product = nodes[component["parent_id"]]
        if scope and (repo["id"] not in group["repositories"] if group else product["id"] != scope):
            continue
        repositories[repo["id"]] = {"id": repo["id"], "name": repo["name"], "product": product["name"],
            "component": component["name"], "branch": branches.get(repo["id"], ""), "evidence": {}}
    findings = []
    with data.connect() as con:
        rows = con.execute("""SELECT e.id,e.created,e.repository_id,a.motor FROM evaluation_display e
            JOIN production_branches b ON b.repo_id=e.repository_id AND b.branch=e.branch AND b.branch!=''
            JOIN artifacts a ON a.evaluation_id=e.id
            WHERE e.state IN ('partial','succeeded') ORDER BY e.created DESC,e.id DESC,a.motor""")
        current = doc = None
        for row in rows:
            repo = repositories.get(row["repository_id"])
            motor = row["motor"]
            if not repo or motor in repo["evidence"]:
                continue
            if current != row["id"]:
                current = row["id"]
                doc = reporting.analyze(current, enrich=False)
            if not doc or motor not in doc["engines"]:
                continue
            repo["evidence"][motor] = {"date": row["created"], "run": current}
            for finding in doc["findings"]:
                if finding["engine"] == motor:
                    findings.append({**finding,"repo":repo["id"],"run":current,"date":row["created"]})
    reporting.prioritize(findings)
    findings.sort(key=lambda f:(f["priority"], reporting.SEV_ORDER.get(f["severity"],9), f["rule"], f["path"]))
    return {"repositories":list(repositories.values()), "findings_count":len(findings),
            "critical":sum(f["severity"]=="critica" for f in findings),
            "high":sum(f["severity"]=="alta" for f in findings), "top":findings[:10]}
