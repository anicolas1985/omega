"""Resumen por conjunto de evaluaciones y fecha de inicio (Argentina)."""
from collections import Counter
from datetime import date, datetime, time, timedelta, timezone
from .. import catalog, data, reporting

LOCAL = timezone(timedelta(hours=-3))

def alert_order(f):
    score = f.get("epss")
    return (f["priority"], -(score if score is not None else -1),
            reporting.SEV_ORDER.get(f["severity"], 9), f["rule"])


def dashboard(filters):
    scope = filters.get("scope","")
    ids = filters.get("ids",[])
    if not isinstance(ids,list) or any(not isinstance(x,str) for x in ids):
        raise ValueError("Selección inválida")
    ids = set(ids)
    start = date.fromisoformat(filters["from"]) if filters.get("from") else None
    end = date.fromisoformat(filters["to"]) if filters.get("to") else None
    if start and end and start > end:
        raise ValueError("La fecha inicial supera a la final")
    predicates, values = [], []
    for day, op in ((start,">="), (end+timedelta(days=1) if end else None,"<")):
        if day:
            predicates.append("e.created "+op+" ?")
            values.append(datetime.combine(day,time.min,LOCAL).astimezone(timezone.utc).isoformat())
    if scope == "production":
        predicates.append("EXISTS (SELECT 1 FROM production_branches b WHERE b.repo_id=e.repository_id AND b.branch=e.branch AND b.branch!='')")
        catalog.production_branches()
    elif scope not in ("","selected"):
        group = next((c for c in catalog.portfolios() if c["id"]==scope),None)
        if group:
            ids_repo=set(group["repositories"])
        else:
            nodes={n["id"]:n for n in catalog.nodes()}
            if nodes.get(scope,{}).get("kind")!="product":
                raise ValueError("Alcance inválido")
            ids_repo={n["id"] for n in nodes.values() if n["kind"]=="repository" and nodes[n["parent_id"]]["parent_id"]==scope}
    clause=" WHERE "+" AND ".join(predicates) if predicates else ""
    with data.connect() as con:
        rows=con.execute("SELECT e.*, (SELECT group_concat(a.sha256) FROM artifacts a WHERE a.evaluation_id=e.id) AS signature FROM evaluation_display e"+clause+" ORDER BY e.created DESC,e.id DESC",values).fetchall()
    runs=[data.public(r) for r in rows if (scope!="selected" or r["id"] in ids) and
          (scope in ("","selected","production") or r["repository_id"] in ids_repo)]
    signatures={r["id"]:r["signature"] for r in rows}
    first=start or (datetime.fromisoformat(runs[-1]["created"]).astimezone(LOCAL).date() if runs else end or datetime.now(LOCAL).date())
    last=end or max(first,datetime.now(LOCAL).date())
    span=(last-first).days+1
    buckets=min(span,6)
    series=[{"date":(first+timedelta(days=(i*span+buckets-1)//buckets)).isoformat(),"counts":Counter(),"lanes":0} for i in range(buckets)]
    found=[]
    counts=Counter()
    with_evidence=0
    latest=None
    for r in runs:
        if r["state"] not in ("partial","succeeded") or not signatures[r["id"]]:
            continue
        doc=reporting.analyze(r["id"],enrich=False)
        if not doc or not doc["engines"]:
            continue
        findings=doc["findings"]
        reporting.prioritize(findings)
        if latest is None:
            latest=r
        with_evidence+=1
        day=datetime.fromisoformat(r["created"]).astimezone(LOCAL).date()
        point=series[min(buckets-1,(day-first).days*buckets//span)]
        point["lanes"]+=1
        for f in findings:
            counts[f["severity"]]+=1
            point["counts"][f["severity"]]+=1
        evidence_dates = {a["motor"]: a["created"] for a in doc["artifacts"]}
        for f in sorted(findings, key=alert_order)[:10]:
            found.append({**f, "run": r["id"], "source": r["repository"] or r["source_name"],
                          "product": r["product"], "branch": r["branch"],
                          "date": evidence_dates.get(f["engine"])})
        found.sort(key=alert_order)
        del found[10:]
    return {"runs":len(runs),"with_evidence":with_evidence,"counts":counts,"latest":latest,"total":sum(counts.values()),"top":found[:10],"series":series,"recent":runs[:5]}
