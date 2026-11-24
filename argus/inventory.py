"""Conciliación de un inventario esperado con los recibos de colectores."""
import json
from datetime import datetime, timezone, timedelta
from integrations import HOST, KINDS, PROFILE


def schema(con):
    con.execute("CREATE TABLE IF NOT EXISTS expected_assets (id INTEGER PRIMARY KEY CHECK(id=1), snapshot TEXT NOT NULL, at TEXT NOT NULL)")


def save(con, value, at):
    assets=value.get("assets") if isinstance(value,dict) else None
    if not isinstance(assets,list) or len(assets)>5000:
        raise ValueError("Inventario inválido")
    keys=set()
    for asset in assets:
        if not isinstance(asset,dict):
            raise ValueError("Activo inválido")
        host,kind,profile=asset.get("host"),asset.get("kind"),asset.get("profile","")
        if not isinstance(host,str) or not HOST.fullmatch(host) or kind not in KINDS or not isinstance(profile,str):
            raise ValueError("Host o motor de inventario inválido")
        if (kind=="openscap" and not PROFILE.fullmatch(profile)) or (kind!="openscap" and profile):
            raise ValueError("Perfil de inventario inválido")
        keys.add((host,kind,profile))
    con.execute("INSERT OR REPLACE INTO expected_assets VALUES(1,?,?)",(json.dumps(sorted(keys)),at))


def compare(con, max_age_hours=24):
    row=con.execute("SELECT snapshot,at FROM expected_assets WHERE id=1").fetchone()
    if not row:
        return {"configured":False,"items":[]}
    expected=set(tuple(x) for x in json.loads(row[0]))
    collected={tuple(r[:3]):r[3] for r in con.execute("""SELECT h.host,h.kind,h.profile,k.last_seen
        FROM collector_keys k JOIN host_integrations h ON h.id=k.integration WHERE k.last_seen IS NOT NULL""")}
    cutoff=datetime.now(timezone.utc)-timedelta(hours=max_age_hours)
    items=[]
    for key in sorted(expected|set(collected)):
        when=collected.get(key)
        status="fuera_de_inventario" if key not in expected else "sin_evidencia"
        if key in expected and when:
            status="observado" if datetime.fromisoformat(when)>=cutoff else "evidencia_vencida"
        items.append(dict(host=key[0],kind=key[1],profile=key[2],last_seen=when,status=status))
    return dict(configured=True,snapshot_at=row[1],max_age_hours=max_age_hours,items=items)
