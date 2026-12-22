"""Programaciones persistentes. El alta de la evaluación y el avance de la agenda son atómicos."""
import calendar
import json
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from .. import auth, data, engines
from ..control_commands import configured_command, settings
from .git_source import host_de, inspect_git, provider_for
from .git_source import ANONIMO, inspect_git, provider_for
from . import variants
from ..errores import EntradaInvalida

UTC = timezone.utc
LOCAL = timezone(timedelta(hours=-3))
PERIOD = {"once": 0, "daily": 1, "weekly": 7, "biweekly": 14, "monthly": None}
PREVIOUS_ACTIVE = ("queued", "running", "cancelling")


def next_due(cadence, anchor, cutoff, day):
    local = anchor.astimezone(LOCAL)
    limit = cutoff.astimezone(LOCAL)
    if cadence == "monthly":
        year, month = limit.year, limit.month
        candidate = local.replace(year=year, month=month,
                                  day=min(day, calendar.monthrange(year, month)[1]))
        if candidate <= limit:
            year, month = year + month // 12, month % 12 + 1
            candidate = local.replace(year=year, month=month,
                                      day=min(day, calendar.monthrange(year, month)[1]))
        return candidate.astimezone(UTC)
    interval = timedelta(days=PERIOD[cadence])
    return anchor + max(1, (cutoff - anchor) // interval + 1) * interval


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
            raise EntradaInvalida()
        return when.astimezone(UTC).isoformat(timespec="seconds")
    except (ValueError, TypeError, AttributeError, OverflowError):
        raise EntradaInvalida("Elegí una fecha futura con zona horaria.") from None


def source_info(input_id):
    with data.connect() as con:
        row = con.execute("SELECT repository,revision,requested_ref FROM input_revisions WHERE input_id=?", (input_id,)).fetchone()
    return dict(row) if row else None


def latest(input_id):
    """Último commit de la rama, con el mismo alias de la bóveda que usó la fuente original (§4)."""
    info = source_info(input_id)
    if not info:
        raise EntradaInvalida("Esta fuente solo permite repetir la misma copia.")
    url = urlsplit(info["repository"])
    try:
        provider = provider_for(host_de(url))
    except ValueError:
        provider = None
    if not provider:
        raise EntradaInvalida("El servidor de la programación ya no está configurado.")
    return inspect_git(dict(provider=provider, project=info["repository"], branch=info["requested_ref"],
                            secret_alias=alias_de(input_id)))["input_id"]


def alias_de(input_id):
    with data.connect() as con:
        row = con.execute("SELECT secret_alias FROM input_sources WHERE input_id=?", (input_id,)).fetchone()
    # Una fuente anónima no tiene alias que reutilizar ni que proteger del borrado.
    return row[0] if row and row[0] != ANONIMO else None


def save(obj, user):
    when = instant(obj.get("due"))
    cadence = obj.get("cadence")
    if cadence not in PERIOD:
        raise EntradaInvalida("Frecuencia inválida.")
    priority = obj.get("priority", "normal")
    dojo = obj.get("defectdojo", False)
    if priority not in data.PRIORITIES or not isinstance(dojo, bool):
        raise EntradaInvalida("Prioridad o selección de DefectDojo inválida.")
    month_day = datetime.fromisoformat(when).astimezone(LOCAL).day
    if obj.get("id"):
        scope = obj.get("scope")
        if scope not in ("next", "series"):
            raise EntradaInvalida("Elegí el alcance del cambio.")
        with data.connect() as con:
            result = con.execute("""UPDATE schedules SET due=?,anchor=CASE WHEN ?='series' THEN ? ELSE anchor END,
                payload=CASE WHEN ?='series' THEN json_patch(payload,?) ELSE payload END,
                cadence=CASE WHEN ?='series' THEN ? ELSE cadence END,state='active',note='',version=version+1
                WHERE id=? AND owner=? AND version=?""",
                (when,scope,when,scope,json.dumps(dict(month_day=month_day,priority=priority,defectdojo=dojo)),scope,cadence,obj["id"],user,obj.get("version")))
            if not result.rowcount:
                raise EntradaInvalida("La programación cambió o pertenece a otro usuario.")
        return obj["id"]
    source = obj.get("input_id")
    checks = obj.get("checks")
    if not isinstance(checks,list) or not checks or any(not isinstance(c,str) or c not in engines.CHECKS for c in checks):
        raise EntradaInvalida("Elegí al menos un control válido.")
    if obj.get("source_policy") not in ("snapshot","branch") or obj.get("control_policy") not in ("current","pinned"):
        raise EntradaInvalida("Elegí la política de fuente y controles.")
    if obj["source_policy"] == "branch" and not source_info(source):
        raise EntradaInvalida("Seguir una rama requiere una fuente Git.")
    payload = {k:obj.get(k) for k in ("input_id","source_name","branch","repository_id","source_policy","control_policy")}
    payload.update(month_day=month_day, priority=priority, defectdojo=dojo)
    payload["checks"] = sorted(set(checks))
    # Alias de la bóveda (nunca el valor): impide borrarlo mientras la programación esté activa (§3).
    payload["secret_alias"] = alias_de(source)
    for k in ("source_name","branch"):
        value = payload[k] or ""
        if not isinstance(value,str) or len(value)>160 or (value and not value.isprintable()):
            raise EntradaInvalida("Nombre de fuente o rama inválido.")
        payload[k]=value
    if payload["repository_id"]:
        from ..catalog import lineage
        if not lineage(payload["repository_id"]):
            raise EntradaInvalida("Repositorio de catálogo inexistente.")
    motors = {engines.CHECKS[c][1] for c in checks}
    for m in list(motors):
        motors.update(engines.CONTRACTS[m]["depends"])
    images = engines.enabled_images()
    if not motors <= images.keys():
        raise EntradaInvalida("Hay un motor sin imagen habilitada.")
    with data.connect() as con:
        if source != "demo" and not con.execute("SELECT 1 FROM inputs WHERE id=?", (source,)).fetchone():
            raise EntradaInvalida("Fuente inexistente.")
        if "selection" in obj:
            selection=variants.resolve(con,obj["selection"])
            profile=obj.get("profile_id") or ""
            if profile and not con.execute("SELECT 1 FROM scan_profiles WHERE id=?",(profile,)).fetchone():
                raise EntradaInvalida("Perfil inexistente.")
            payload.update(profile_id=profile,selection=obj["selection"])
            if obj["control_policy"]=="pinned":
                payload["pinned_variants"]=selection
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
        rows = con.execute("""SELECT s.*, e.state AS previous_state FROM schedules s
                            LEFT JOIN evaluations e ON e.id=s.last_run
                            WHERE s.owner=? ORDER BY s.due""", (user,)).fetchall()
    now = data.now()
    result = []
    for row in rows:
        item = dict(row)
        previous_state = item.pop("previous_state")
        if item["state"] == "active" and item["due"] <= now and previous_state in PREVIOUS_ACTIVE:
            item["note"] = "Esperando que termine la última ejecución."
        item["payload"] = json.loads(item["payload"])
        result.append(item)
    return result


def pause(obj, user):
    with data.connect() as con:
        changed = con.execute("UPDATE schedules SET state='paused',version=version+1 WHERE id=? AND owner=? AND version=?",
                              (obj.get("id"), user, obj.get("version"))).rowcount
    if not changed:
        raise EntradaInvalida("Recargá las programaciones.")


def change(action, obj, user):
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute("SELECT * FROM schedules WHERE id=? AND owner=? AND version=?",
                          (obj.get("id"), user, obj.get("version"))).fetchone()
        if not row:
            raise EntradaInvalida("La programación cambió o pertenece a otro usuario.")
        if action == "delete":
            con.execute("DELETE FROM schedules WHERE id=?", (row["id"],))
            return
        if row["state"] != "paused":
            raise EntradaInvalida("Solo se puede reanudar una programación pausada.")
        due = datetime.fromisoformat(row["due"])
        anchor = datetime.fromisoformat(row["anchor"])
        now = datetime.now(UTC)
        if due <= now:
            if row["cadence"] == "once":
                raise EntradaInvalida("Reprogramá la ejecución única con una fecha futura.")
            day = json.loads(row["payload"]).get("month_day", anchor.astimezone(LOCAL).day)
            due = next_due(row["cadence"], anchor, now, day)
            anchor = due
        con.execute("UPDATE schedules SET state='active',note='',due=?,anchor=?,version=version+1 WHERE id=?",
                    (due.isoformat(), anchor.isoformat(), row["id"]))


def dispatch(row):
    p=json.loads(row["payload"])
    identity=auth.user(row["owner"])
    if not identity or not identity["active"] or "evaluar" not in auth.permissions(identity["role"]):
        raise EntradaInvalida("El solicitante ya no puede iniciar evaluaciones.")
    if any(engines.enabled_images().get(m)!=v for m,v in p.get("images",{}).items()):
        raise EntradaInvalida("Cambió una imagen fijada. Revisá la programación.")
    source=latest(p["input_id"]) if p["source_policy"]=="branch" else p["input_id"]
    recurring = row["cadence"] != "once"
    anchor = datetime.fromisoformat(row["anchor"])
    if recurring:
        cutoff = max(datetime.now(UTC), datetime.fromisoformat(row["due"]), anchor)
        anchor = next_due(row["cadence"], anchor, cutoff, p.get("month_day", anchor.astimezone(LOCAL).day))
    def record(con,eid):
        changed=con.execute("""UPDATE schedules SET due=?,anchor=?,last_run=?,state=?,note='',version=version+1
            WHERE id=? AND version=? AND state='active'""",
            (anchor.isoformat(),anchor.isoformat(),eid,"active" if recurring else "done",row["id"],row["version"]))
        if not changed.rowcount:
            raise EntradaInvalida("La programación cambió durante el despacho.")
        if p.get("defectdojo"):
            con.execute("INSERT INTO defectdojo_scheduled VALUES(?,?)", (eid,row["id"]))
        con.execute("INSERT INTO audit_log(at,actor,action,resource,detail) VALUES(?,?,?,?,?)",
                    (data.now(),row["owner"],"evaluacion.alta",eid,row["id"]))
    if "selection" in p:
        return variants.launch({**p,"input_id":source},record,p.get("pinned_variants"))
    return data.create(source,p.get("priority","normal"),p["repository_id"],source_name=p["source_name"],branch=p["branch"],
                       checks=p["checks"],frozen=p.get("commands"),on_create=record)


def tick():
    with data.connect() as con:
        # La ocurrencia queda vencida hasta que termine la anterior. Se omiten
        # las demás ocurrencias perdidas al calcular la próxima fecha en dispatch.
        rows = con.execute("""SELECT s.* FROM schedules s
                            WHERE s.state='active' AND s.due<=? AND NOT EXISTS (
                                SELECT 1 FROM evaluations e
                                WHERE e.id=s.last_run AND e.state IN (?,?,?)
                            ) ORDER BY s.due LIMIT 10""", (data.now(), *PREVIOUS_ACTIVE)).fetchall()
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
