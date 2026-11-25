"""Consulta transversal paginada sobre las evidencias recuperadas por el Core."""
from functools import lru_cache
from .. import data, reporting


@lru_cache(maxsize=64)
def findings(root, eid, signature):
    result=reporting.analyze(eid,enrich=False)
    return result["findings"] if result else []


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
            primary = min(group, key=lambda f: reporting.SEV_ORDER.get(f["severity"], 9))
            yield {**primary, "sources": [
                {k: f.get(k) for k in ("id", "engine", "severity", "rule")} for f in group
            ]}


def search(query):
    term=query.get("q",[""])[0].strip().casefold()[:180]
    eid=query.get("run",[""])[0]
    fid=query.get("finding",[""])[0]
    offset=max(0,int(query.get("offset",["0"])[0]))
    if not term and not eid:
        return {"items":[],"total":0}
    with data.connect() as con:
        rows=con.execute("""SELECT e.*,group_concat(a.sha256) signature FROM evaluation_display e
            JOIN artifacts a ON a.evaluation_id=e.id WHERE (?='' OR e.id=?)
            GROUP BY e.id ORDER BY e.created DESC""",(eid,eid)).fetchall()
    items=[]
    total=0
    for row in rows:
        candidates = findings(str(data.ROOT),row["id"],row["signature"])
        if not fid and query.get("group") == ["1"]:
            candidates = correlated(candidates)
        for f in candidates:
            if fid and f["id"]!=fid:
                continue
            fields=[f.get(k) for k in ("id","cve","rule","message","path","package","engine")]
            fields.extend(source["engine"] for source in f.get("sources", []))
            fields.extend([row["product"],row["repository"],row["branch"]])
            if term and not any(term in str(v).casefold() for v in fields if v):
                continue
            if offset<=total<offset+30:
                items.append({**f,"run":row["id"],"product":row["product"],"branch":row["branch"],
                              "repository":row["repository"] or row["source_name"]})
            total+=1
    return {"items":items,"total":total}
