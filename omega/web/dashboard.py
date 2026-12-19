"""Resumen por conjunto de evaluaciones y fecha de inicio (Argentina)."""
from collections import Counter
from datetime import date, datetime, time, timedelta, timezone
from .. import analisis, catalog, data, plazos, reporting
from ..errores import EntradaInvalida

LOCAL = timezone(timedelta(hours=-3))

def alert_order(f):
    score = f.get("epss")
    return (f["priority"], -(score if score is not None else -1),
            analisis.SEV_ORDER.get(f["severity"], 9), f["rule"])


def scoped_runs(filters, solo_catalogo=False):
    scope = filters.get("scope","")
    ids = filters.get("ids",[])
    if not isinstance(ids,list) or any(not isinstance(x,str) for x in ids):
        raise EntradaInvalida("Selección inválida")
    ids = set(ids)
    start = date.fromisoformat(filters["from"]) if filters.get("from") else None
    end = date.fromisoformat(filters["to"]) if filters.get("to") else None
    if start and end and start > end:
        raise EntradaInvalida("La fecha inicial supera a la final")
    predicates, values = [], []
    if solo_catalogo:
        # Las evaluaciones ad-hoc (sin repositorio del catálogo) no entran en las métricas.
        predicates.append("e.repository_id IS NOT NULL")
    for day, op in ((start,">="), (end+timedelta(days=1) if end else None,"<")):
        if day:
            predicates.append("e.created "+op+" ?")
            values.append(datetime.combine(day,time.min,LOCAL).astimezone(timezone.utc).isoformat())
    if scope == "production" or filters.get("production"):
        predicates.append("EXISTS (SELECT 1 FROM production_branches b WHERE b.repo_id=e.repository_id AND b.branch=e.branch AND b.branch!='')")
        catalog.production_branches()
    if scope not in ("","selected","production"):
        group = next((c for c in catalog.portfolios() if c["id"]==scope),None)
        if group:
            ids_repo=set(group["repositories"])
        else:
            nodes={n["id"]:n for n in catalog.nodes()}
            if nodes.get(scope,{}).get("kind")!="product":
                raise EntradaInvalida("Alcance inválido")
            ids_repo={n["id"] for n in nodes.values() if n["kind"]=="repository" and nodes[n["parent_id"]]["parent_id"]==scope}
    clause=" WHERE "+" AND ".join(predicates) if predicates else ""
    with data.connect() as con:
        rows=con.execute("SELECT e.*, (SELECT group_concat(a.sha256) FROM artifacts a WHERE a.evaluation_id=e.id) AS signature FROM evaluation_display e"+clause+" ORDER BY e.created DESC,e.id DESC",values).fetchall()
    runs=[data.public(r) for r in rows if (scope!="selected" or r["id"] in ids) and
          (scope in ("","selected","production") or r["repository_id"] in ids_repo)]
    signatures={r["id"]:r["signature"] for r in rows}
    return runs, signatures, start, end


def repository_key(run):
    if run["repository_id"]:
        return ("catalog", run["repository_id"])
    return ("source", run["source_name"])


def evidence(runs, signatures):
    for run in runs:
        if run["state"] in ("partial", "succeeded") and signatures[run["id"]]:
            doc = analisis.analyze(run["id"], enrich=False)
            if doc and doc["engines"]:
                yield run, doc


def dashboard(filters):
    runs, signatures, start, end = scoped_runs(filters, solo_catalogo=True)
    first=start or (datetime.fromisoformat(runs[-1]["created"]).astimezone(LOCAL).date() if runs else end or datetime.now(LOCAL).date())
    last=end or max(first,datetime.now(LOCAL).date())
    span=(last-first).days+1
    buckets=min(span,6)
    series=[{"date":(first+timedelta(days=(i*span+buckets-1)//buckets)).isoformat(),"counts":Counter(),"lanes":0} for i in range(buckets)]
    found=[]
    counts=Counter()
    with_evidence=0
    latest=None
    current = set()
    repositories = set()
    incomplete = set()
    kev = 0
    historias = {}
    for r, doc in evidence(runs, signatures):
        findings = doc["findings"]
        day = datetime.fromisoformat(r["created"]).astimezone(LOCAL).date()
        point = series[min(buckets-1, (day-first).days*buckets//span)]
        point["lanes"] += 1
        point["counts"].update(f["severity"] for f in findings)
        repo = repository_key(r)
        key = (repo, r["branch"] or "")
        historias.setdefault(key, []).append(doc)
        if key in current:
            continue
        current.add(key)
        repositories.add(repo)
        if r["state"] == "partial":
            incomplete.add(key)
        analisis.prioritize(findings)
        counts.update(f["severity"] for f in findings)
        kev += sum(bool(f.get("en_kev")) for f in findings)
        latest = latest or r
        with_evidence += 1
        evidence_dates = {a["motor"]: a["created"] for a in doc["artifacts"]}
        for f in sorted(findings, key=alert_order)[:10]:
            found.append({**f, "run": r["id"], "source": r["repository"] or r["source_name"],
                          "product": r["product"], "branch": r["branch"],
                          "date": evidence_dates.get(f["engine"])})
        found.sort(key=alert_order)
        del found[10:]
    missing = {(repository_key(r), r["branch"] or "") for r in runs} - current
    # Cada punto de la tendencia cierra donde empieza el siguiente; el último, al terminar su día.
    cierres = [p["date"] for p in series[1:]] + [(last + timedelta(days=1)).isoformat()]
    remediacion = plazos.metricas(list(historias.values()), [datetime.combine(date.fromisoformat(c), time.min, LOCAL)
                                                             - timedelta(microseconds=1) for c in cierres])
    for point, punto in zip(series, remediacion["tendencia"]):
        point["abiertos"] = punto["abiertos"]
    return {"repos":len(repositories),"kev":kev,"incomplete":len(incomplete | missing),"runs":len(runs),"with_evidence":with_evidence,"counts":counts,"latest":latest,"total":sum(counts.values()),"top":found[:10],"series":series,"recent":runs[:5],"remediacion":remediacion}
