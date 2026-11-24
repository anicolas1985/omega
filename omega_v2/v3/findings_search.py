"""Consulta transversal paginada sobre las evidencias recuperadas por el Core."""
from functools import lru_cache
from .. import data, reporting


@lru_cache(maxsize=64)
def findings(root, eid, signature):
    result=reporting.analyze(eid,enrich=False)
    return result["findings"] if result else []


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
        for f in findings(str(data.ROOT),row["id"],row["signature"]):
            if fid and f["id"]!=fid:
                continue
            fields=[f.get(k) for k in ("id","cve","rule","message","path","package","engine")]
            fields.extend([row["product"],row["repository"],row["branch"]])
            if term and not any(term in str(v).casefold() for v in fields if v):
                continue
            if offset<=total<offset+30:
                items.append({**f,"run":row["id"],"product":row["product"],"branch":row["branch"],
                              "repository":row["repository"] or row["source_name"]})
            total+=1
    return {"items":items,"total":total}
