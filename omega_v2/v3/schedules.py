"""Programaciones persistentes. El alta de la evaluación y el avance de la agenda son atómicos."""
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from .. import auth, data, engines
from ..control_commands import configured_command, settings
from .git_source import inspect_git

UTC = timezone.utc
PERIOD = {"once": 0, "daily": 1, "weekly": 7}


def initialize():
    with data.connect() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS schedules(
            id TEXT PRIMARY KEY, owner TEXT NOT NULL, payload TEXT NOT NULL,
            cadence TEXT NOT NULL, anchor TEXT NOT NULL, due TEXT NOT NULL,
            state TEXT NOT NULL, version INTEGER NOT NULL, last_run TEXT, note TEXT NOT NULL)""")


def instant(value):
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if when.tzinfo is None or when <= datetime.now(UTC):
            raise ValueError()
        return when.astimezone(UTC).isoformat(timespec="seconds")
    except (ValueError, TypeError, AttributeError, OverflowError):
        raise ValueError("Elegí una fecha futura con zona horaria.") from None


def source_info(input_id):
    with data.connect() as con:
        row = con.execute("SELECT repository,revision,requested_ref FROM input_revisions WHERE input_id=?", (input_id,)).fetchone()
    return dict(row) if row else None


def latest(input_id, token=""):
    info = source_info(input_id)
    if not info:
        raise ValueError("Esta fuente solo permite repetir la misma copia.")
    url = urlsplit(info["repository"])
    provider = {"github.com":"github","gitlab.com":"gitlab"}.get(url.hostname)
    # Secreto opcional por URL exacta, administrado en el entorno del Core.
    if not token:
        token = json.loads(os.environ.get("OMEGA_SCHEDULE_GIT_TOKENS", "{}")).get(info["repository"], "")
    return inspect_git(dict(provider=provider, project=info["repository"], branch=info["requested_ref"], token=token))["input_id"]


def save(obj, user):
    when = instant(obj.get("due"))
    cadence = obj.get("cadence")
    if cadence not in PERIOD:
        raise ValueError("Frecuencia inválida.")
    if obj.get("id"):
        scope = obj.get("scope")
        if scope not in ("next", "series"):
            raise ValueError("Elegí el alcance del cambio.")
        with data.connect() as con:
            result = con.execute("""UPDATE schedules SET due=?,anchor=CASE WHEN ?='series' THEN ? ELSE anchor END,
                cadence=CASE WHEN ?='series' THEN ? ELSE cadence END,state='active',note='',version=version+1
                WHERE id=? AND owner=? AND version=?""",
                (when,scope,when,scope,cadence,obj["id"],user,obj.get("version")))
            if not result.rowcount:
                raise ValueError("La programación cambió o pertenece a otro usuario.")
        return obj["id"]
    source = obj.get("input_id")
    checks = obj.get("checks")
    if not isinstance(checks,list) or not checks or any(not isinstance(c,str) or c not in engines.CHECKS for c in checks):
        raise ValueError("Elegí al menos un control válido.")
    if obj.get("source_policy") not in ("snapshot","branch") or obj.get("control_policy") not in ("current","pinned"):
        raise ValueError("Elegí la política de fuente y controles.")
    if obj["source_policy"] == "branch" and not source_info(source):
        raise ValueError("Seguir una rama requiere una fuente Git.")
    payload = {k:obj.get(k) for k in ("input_id","source_name","branch","repository_id","source_policy","control_policy")}
    payload["checks"] = sorted(set(checks))
    for k in ("source_name","branch"):
        value = payload[k] or ""
        if not isinstance(value,str) or len(value)>160 or (value and not value.isprintable()):
            raise ValueError("Nombre de fuente o rama inválido.")
        payload[k]=value
    if payload["repository_id"]:
        from ..catalog import lineage
        if not lineage(payload["repository_id"]):
            raise ValueError("Repositorio de catálogo inexistente.")
    motors = {engines.CHECKS[c][1] for c in checks}
    for m in list(motors):
        motors.update(engines.CONTRACTS[m]["depends"])
    images = engines.enabled_images()
    if not motors <= images.keys():
        raise ValueError("Hay un motor sin imagen habilitada.")
    with data.connect() as con:
        if source != "demo" and not con.execute("SELECT 1 FROM inputs WHERE id=?", (source,)).fetchone():
            raise ValueError("Fuente inexistente.")
        if obj["control_policy"]=="pinned":
            configured=settings(con)
            payload["commands"]={m:configured_command(m,checks,configured) or engines.scan_command(m,checks) for m in motors}
            payload["images"]={m:images[m] for m in motors}
        sid="ag-"+uuid.uuid4().hex[:20]
        con.execute("INSERT INTO schedules VALUES(?,?,?,?,?,?,'active',1,NULL,'')",
                    (sid,user,json.dumps(payload),cadence,when,when))
    return sid


def listing(user):
    with data.connect() as con:
        rows=con.execute("SELECT * FROM schedules WHERE owner=? ORDER BY due",(user,)).fetchall()
    return [{**dict(r),"payload":json.loads(r["payload"])} for r in rows]


def dispatch(row):
    p=json.loads(row["payload"])
    identity=auth.user(row["owner"])
    if not identity or not identity["active"] or "evaluar" not in auth.permissions(identity["role"]):
        raise ValueError("El solicitante ya no puede iniciar evaluaciones.")
    if any(engines.enabled_images().get(m)!=v for m,v in p.get("images",{}).items()):
        raise ValueError("Cambió una imagen fijada. Revisá la programación.")
    source=latest(p["input_id"]) if p["source_policy"]=="branch" else p["input_id"]
    step=PERIOD[row["cadence"]]
    anchor=datetime.fromisoformat(row["anchor"])
    if step:
        cutoff=max(datetime.now(UTC),datetime.fromisoformat(row["due"]))
        anchor+=timedelta(days=step)
        while anchor<=cutoff:
            anchor+=timedelta(days=step)
    def record(con,eid):
        changed=con.execute("""UPDATE schedules SET due=?,anchor=?,last_run=?,state=?,note='',version=version+1
            WHERE id=? AND version=? AND state='active'""",
            (anchor.isoformat(),anchor.isoformat(),eid,"active" if step else "done",row["id"],row["version"]))
        if not changed.rowcount:
            raise ValueError("La programación cambió durante el despacho.")
        con.execute("INSERT INTO audit_log(at,actor,action,resource,detail) VALUES(?,?,?,?,?)",
                    (data.now(),row["owner"],"evaluacion.alta",eid,row["id"]))
    return data.create(source,"normal",p["repository_id"],source_name=p["source_name"],branch=p["branch"],
                       checks=p["checks"],frozen=p.get("commands"),on_create=record)


def tick():
    with data.connect() as con:
        rows=con.execute("SELECT * FROM schedules WHERE state='active' AND due<=? ORDER BY due LIMIT 10",(data.now(),)).fetchall()
    for row in rows:
        try:
            dispatch(row)
        except Exception as exc:
            note=str(exc)[:180] if isinstance(exc,ValueError) else "Falló la preparación de la fuente."
            with data.connect() as con:
                con.execute("UPDATE schedules SET state='paused',note=?,version=version+1 WHERE id=? AND version=?",(note,row["id"],row["version"]))


def background(stop):
    while not stop.is_set():
        try:
            tick()
        except Exception as exc:
            print("OMEGA agenda:",type(exc).__name__,flush=True)
        stop.wait(15)
