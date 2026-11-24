"""ARGUS MVP: consola web y observaciones Control Health manuales."""
import profiles
import recipes
import inventory
import integrations
import runtime_trace
import sso
import hashlib
import hmac
import re
import secrets
import uuid
import json
import os
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent
CATALOG = json.loads((BASE / "catalog" / "cases.json").read_text(encoding="utf-8"))
DB = Path(os.environ.get("ARGUS_DB", str(BASE / "data" / "argus.sqlite")))
MAX_REQUEST_BYTES = 16384
# Rutas permitidas: nunca exponer arbitrariamente archivos del contenedor.
WEB_FILES = {
    "/": ("web/index.html", "text/html; charset=utf-8"),
    "/ui/styles.css": ("web/styles.css", "text/css; charset=utf-8"),
    "/ui/sso.js": ("web/sso.js","text/javascript; charset=utf-8"),
    "/ui/app.js": ("web/app.js", "text/javascript; charset=utf-8"),
}
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self' https://login.microsoftonline.com; font-src 'self'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"
)


def now():
    return datetime.now(timezone.utc).isoformat()

def database():
    DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("""CREATE TABLE IF NOT EXISTS controls (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        asset TEXT NOT NULL,
        control TEXT NOT NULL,
        expected TEXT NOT NULL,
        observed TEXT,
        status TEXT NOT NULL,
        evidence TEXT NOT NULL,
        source TEXT NOT NULL,
        observed_at TEXT NOT NULL
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action TEXT NOT NULL,
        resource TEXT NOT NULL,
        actor TEXT NOT NULL,
        at TEXT NOT NULL
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS assets (
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, name TEXT NOT NULL,
        authorized INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL, created TEXT NOT NULL,
        UNIQUE(kind, name))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS executions (
        id TEXT PRIMARY KEY, tool TEXT NOT NULL, scope TEXT NOT NULL, state TEXT NOT NULL,
        token TEXT NOT NULL, requested_by TEXT NOT NULL, created TEXT NOT NULL,
        started TEXT, finished TEXT, tool_version TEXT, evidence_sha256 TEXT, note TEXT NOT NULL DEFAULT '')""")
    conn.execute("CREATE TABLE IF NOT EXISTS function_settings (tool TEXT PRIMARY KEY, timeout INTEGER NOT NULL, unbuffered INTEGER NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS execution_settings (id TEXT PRIMARY KEY, timeout INTEGER NOT NULL, due TEXT, unbuffered INTEGER NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS recurrence (eid TEXT PRIMARY KEY, series TEXT NOT NULL, cadence TEXT NOT NULL, anchor TEXT NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS setup_profiles(kind TEXT,name TEXT,params TEXT NOT NULL,revision INTEGER NOT NULL,PRIMARY KEY(kind,name))")
    integrations.schema(conn)
    runtime_trace.schema(conn)
    inventory.schema(conn)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(controls)")}
    for col, ddl in (("execution_id", "TEXT"), ("control_id", "TEXT"), ("kind", "TEXT NOT NULL DEFAULT 'manual'")):
        if col not in cols:
            conn.execute(f"ALTER TABLE controls ADD COLUMN {col} {ddl}")
    conn.commit()
    return conn

def check_token(header, allowed=("admin", "viewer")):
    if not header.startswith("Bearer "):
        return None
    supplied = header[len("Bearer "):]
    for role, name in (("admin", "ARGUS_API_TOKEN"), ("viewer", "ARGUS_VIEW_TOKEN")):
        expected = os.environ.get(name, "")
        if role in allowed and len(expected) >= 20 and hmac.compare_digest(expected, supplied):
            return role
    return None

def record_observation(data):
    if not isinstance(data, dict):
        raise ValueError("Se requiere objeto JSON")
    for field in ("asset", "control", "expected", "source"):
        value = data.get(field)
        if not isinstance(value, str) or not 1 <= len(value.strip()) <= 200:
            raise ValueError("Campo inválido: " + field)
    status = data.get("status")
    if status not in ("ok", "deviation", "error", "not_evaluated"):
        raise ValueError("Estado inválido")
    observed = data.get("observed", "")
    evidence = data.get("evidence", "")
    if not isinstance(observed, str) or len(observed) > 2000:
        raise ValueError("observed inválido")
    if not isinstance(evidence, str) or len(evidence) > 4096:
        raise ValueError("evidence inválida")
    if status in ("ok", "deviation") and (not observed.strip() or not evidence.strip()):
        raise ValueError("ok/deviation requieren observed y evidence")
    return (data["asset"].strip(), data["control"].strip(), data["expected"].strip(),
            observed.strip(), status, evidence.strip(), data["source"].strip(), now())

EVIDENCE = DB.parent / "evidencias"
NAMESPACE_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
EXECUTABLE_TOOLS = {"k8s-control-health": "Control Health Kubernetes (solo lectura)",
                    "kubescape": "Kubescape NSA · Pods desplegados"}
EXEC_ID = re.compile(r"^exe-[a-f0-9]{20}$")


def audit(con, action, resource, actor):
    con.execute("INSERT INTO audit (action,resource,actor,at) VALUES (?,?,?,?)", (action, resource, actor, now()))


def add_asset(name, actor):
    if not isinstance(name, str) or not NAMESPACE_RE.fullmatch(name):
        raise ValueError("Nombre de namespace inválido")
    with database() as con:
        con.execute("INSERT OR IGNORE INTO assets (kind,name,authorized,created_by,created) VALUES (?,?,1,?,?)",
                    ("k8s-namespace", name, actor, now()))
        con.execute("UPDATE assets SET authorized=1 WHERE kind='k8s-namespace' AND name=?", (name,))
        audit(con, "asset.authorized", "k8s:" + name, actor)
        return dict(con.execute("SELECT * FROM assets WHERE kind='k8s-namespace' AND name=?", (name,)).fetchone())


def set_asset_authorization(asset_id, authorized, actor):
    with database() as con:
        cur = con.execute("UPDATE assets SET authorized=? WHERE id=?", (int(bool(authorized)), asset_id))
        if not cur.rowcount:
            raise ValueError("Activo inexistente")
        audit(con, "asset." + ("authorized" if authorized else "revoked"), str(asset_id), actor)


def saved_recipe(con, tool):
    row = con.execute("SELECT timeout,unbuffered FROM function_settings WHERE tool=?", (tool,)).fetchone()
    return recipes.recipe(tool, row["timeout"] if row else None, bool(row["unbuffered"]) if row else False)


def create_execution(tool, asset_ids, actor, due=None, cadence="once"):
    if tool not in EXECUTABLE_TOOLS:
        raise ValueError("Herramienta no ejecutable en esta versión")
    if not isinstance(asset_ids, list) or not 1 <= len(asset_ids) <= 20:
        raise ValueError("Seleccioná entre 1 y 20 activos")
    with database() as con:
        con.execute("BEGIN IMMEDIATE")
        due = recipes.future(due) if due is not None else None
        if cadence not in ("once","daily","weekly") or (cadence!="once" and due is None):
            raise ValueError("La recurrencia requiere una fecha futura")
        definition = saved_recipe(con, tool)
        rows = [con.execute("SELECT * FROM assets WHERE id=?", (a,)).fetchone() for a in asset_ids]
        if any(r is None or not r["authorized"] for r in rows):
            raise ValueError("Solo se ejecuta sobre activos autorizados")
        eid = "exe-" + uuid.uuid4().hex[:20]
        con.execute("INSERT INTO executions (id,tool,scope,state,token,requested_by,created) VALUES (?,?,?,?,?,?,?)",
                    (eid, tool, json.dumps(sorted(r["name"] for r in rows)), "scheduled" if due else "queued",
                     secrets.token_urlsafe(32), actor, now()))
        con.execute("INSERT INTO execution_settings VALUES (?,?,?,?)", (eid, definition["timeout"], due, definition["unbuffered"]))
        if due:
            con.execute("INSERT INTO recurrence VALUES (?,?,?,?)",(eid,eid,cadence,due))
        audit(con, "execution.requested", eid, actor)
    return execution(eid)


def public_execution(row):
    item = {k: row[k] for k in row.keys() if k != "token"}
    item["scope"] = json.loads(item["scope"])
    return item


def execution(eid, with_results=False):
    with database() as con:
        row = con.execute("SELECT * FROM executions WHERE id=?", (eid,)).fetchone()
        if not row:
            return None
        item = public_execution(row)
        config = con.execute("SELECT timeout,due,unbuffered FROM execution_settings WHERE id=?", (eid,)).fetchone()
        item["recipe"] = recipes.recipe(row["tool"], config["timeout"], bool(config["unbuffered"])) if config else None
        item["due"] = config["due"] if config else None
        recurrence = con.execute("SELECT series,cadence FROM recurrence WHERE eid=?",(eid,)).fetchone()
        item["cadence"] = recurrence["cadence"] if recurrence else "once"
        item["series"] = recurrence["series"] if recurrence else None
        if with_results:
            obs = [dict(r) for r in con.execute(
                "SELECT asset,control_id,control,expected,observed,status,evidence FROM controls "
                "WHERE execution_id=? ORDER BY asset,control_id", (eid,))]
            item["observations"] = obs
            prev = con.execute("SELECT id FROM executions WHERE tool=? AND scope=? AND state IN ('succeeded','partial') "
                               "AND created<? ORDER BY created DESC LIMIT 1",
                               (row["tool"], row["scope"], row["created"])).fetchone()
            item["previous"] = prev["id"] if prev else None
            if prev:
                before = {(r["asset"], r["control_id"]): r["status"] for r in con.execute(
                    "SELECT asset,control_id,status FROM controls WHERE execution_id=?", (prev["id"],))}
                item["changes"] = [{"asset": o["asset"], "control_id": o["control_id"], "control": o["control"],
                                    "before": before.get((o["asset"], o["control_id"])), "after": o["status"]}
                                   for o in obs if before.get((o["asset"], o["control_id"])) != o["status"]]
        return item


def execution_state(eid):
    with database() as con:
        row = con.execute("SELECT state FROM executions WHERE id=?", (eid,)).fetchone()
        return row["state"] if row else "missing"


def claim_execution():
    with database() as con:
        con.execute("BEGIN IMMEDIATE")
        pending = con.execute("SELECT e.id,e.scope FROM executions e JOIN execution_settings s ON s.id=e.id WHERE state='scheduled' AND s.due<=?", (now(),)).fetchall()
        for item in pending:
            allowed = {r[0] for r in con.execute("SELECT name FROM assets WHERE authorized=1")}
            valid = set(json.loads(item["scope"])).issubset(allowed)
            recurrence = con.execute("SELECT * FROM recurrence WHERE eid=?", (item["id"],)).fetchone()
            if valid and recurrence and recurrence["cadence"] in ("daily","weekly"):
                step = timedelta(days=1 if recurrence["cadence"]=="daily" else 7)
                following = datetime.fromisoformat(recurrence["anchor"]) + step
                current = datetime.now(timezone.utc)
                if following <= current:
                    following += (1 + (current-following)//step)*step
                next_id = "exe-" + uuid.uuid4().hex[:20]
                con.execute("""INSERT INTO executions(id,tool,scope,state,token,requested_by,created)
                    SELECT ?,tool,scope,'scheduled',?,requested_by,? FROM executions WHERE id=?""",
                    (next_id,secrets.token_urlsafe(32),now(),item["id"]))
                con.execute("INSERT INTO execution_settings SELECT ?,timeout,?,unbuffered FROM execution_settings WHERE id=?",
                    (next_id,following.isoformat(),item["id"]))
                con.execute("INSERT INTO recurrence VALUES(?,?,?,?)",(next_id,recurrence["series"],recurrence["cadence"],following.isoformat()))
            con.execute("UPDATE executions SET state=?,note=? WHERE id=?", ("queued" if valid else "failed", "" if valid else "Autorización revocada", item["id"]))
        row = con.execute("SELECT * FROM executions WHERE state='queued' ORDER BY created LIMIT 1").fetchone()
        if row:
            con.execute("UPDATE executions SET state='running',started=? WHERE id=?", (now(), row["id"]))
        con.commit()
        if row:
            settings = con.execute("SELECT timeout,unbuffered FROM execution_settings WHERE id=?", (row["id"],)).fetchone()
            return {**dict(row), "timeout": settings[0] if settings else None, "unbuffered": bool(settings[1]) if settings else False}
        return None


def finish_execution(eid, state, note):
    with database() as con:
        con.execute("UPDATE executions SET state=?,finished=?,note=?,token='' WHERE id=? AND state='running'",
                    (state, now(), note[:300], eid))


def recover_executions():
    with database() as con:
        con.execute("UPDATE executions SET state='failed',finished=?,note=?,token='' WHERE state='running'",
                    (now(), "Ejecutor reiniciado durante la ejecución"))


def ingest_result(eid, supplied, payload):
    with database() as con:
        row = con.execute("SELECT * FROM executions WHERE id=?", (eid,)).fetchone()
        if not row or row["state"] != "running" or not row["token"] or not hmac.compare_digest(row["token"], supplied):
            raise PermissionError("credencial de ejecución inválida")
    data = json.loads(payload)
    if data.get("execution") != eid or data.get("tool") != row["tool"] or data.get("scope") != json.loads(row["scope"]):
        raise ValueError("resultado no corresponde a la ejecución")
    allowed_assets = {"k8s:" + n for n in json.loads(row["scope"])}
    records = []
    for o in data.get("observations", []):
        if o.get("asset") not in allowed_assets or o.get("status") not in ("ok", "deviation", "error", "not_evaluated"):
            raise ValueError("observación fuera de alcance")
        records.append((o["asset"], str(o["control"])[:200], str(o["expected"])[:200], str(o.get("observed", ""))[:2000],
                        o["status"], str(o.get("evidence", ""))[:4096], "automatico:" + row["tool"], now(),
                        eid, str(o.get("control_id", ""))[:80], "automatico"))
    sha = hashlib.sha256(payload).hexdigest()
    state = "partial" if data.get("errors") else "succeeded"
    with database() as con:
        # El token debe seguir vigente al persistir, incluso con colectores concurrentes.
        con.execute("BEGIN IMMEDIATE")
        current = con.execute("SELECT state,token FROM executions WHERE id=?", (eid,)).fetchone()
        if not current or current["state"] != "running" or not hmac.compare_digest(current["token"], supplied):
            raise PermissionError("credencial de ejecución inválida")
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=EVIDENCE, delete=False) as tmp:
            staged = Path(tmp.name)
        try:
            staged.write_bytes(payload)
            staged.replace(EVIDENCE / (eid + ".json"))
        finally:
            staged.unlink(missing_ok=True)
        con.executemany("INSERT INTO controls (asset,control,expected,observed,status,evidence,source,observed_at,"
                        "execution_id,control_id,kind) VALUES (?,?,?,?,?,?,?,?,?,?,?)", records)
        con.execute("UPDATE executions SET state=?,finished=?,tool_version=?,evidence_sha256=?,token='',note=? "
                    "WHERE id=? AND state='running'",
                    (state, now(), str(data.get("tool_version", ""))[:80], sha,
                     "%d observaciones, %d errores" % (len(records), len(data.get("errors", []))), eid))
        audit(con, "execution." + state, eid, "colector")
    return state


class Handler(BaseHTTPRequestHandler):
    server_version = "ArgusMVP/0.2"
    def log_message(self, fmt, *args):
        # Evitar registrar headers, tokens y cuerpos.
        print(now(), self.client_address[0], fmt % args, flush=True)

    def send_json(self, code, body):
        payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def send_static(self, path):
        route = WEB_FILES.get(path)
        if route is None:
            return self.send_json(404, {"error": "ruta no encontrada"})
        relative_path, mime_type = route
        try:
            payload = (BASE / relative_path).read_bytes()
        except OSError:
            return self.send_json(503, {"error": "recurso web no disponible"})
        self.send_response(200)
        self.send_header("Content-Type", mime_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        self.end_headers()
        self.wfile.write(payload)

    def auth(self, roles=("admin", "viewer")):
        role = check_token(self.headers.get("Authorization", ""), roles)
        if not role and self.headers.get("Authorization","").startswith("Bearer "):
            identity = sso.identity(self.headers["Authorization"][7:])
            if identity and identity[0] in roles:
                role,self.principal = identity
        if not role:
            self.send_json(401, {"error": "no autorizado"})
        return role

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in WEB_FILES:
            return self.send_static(path)
        if path == "/api/v1/sso":
            return self.send_json(200,sso.config() or {})
        if path == "/healthz":
            return self.send_json(200, {"service": "argus", "state": "up",
                                        "note": "no verifica integraciones externas"})
        role = self.auth()
        if not role:
            return
        if path == "/api/v1/setup-profiles":
            with database() as con:
                items = [{"kind":r["kind"],"name":r["name"],"revision":r["revision"],"values":json.loads(r["params"])}
                         for r in con.execute("SELECT * FROM setup_profiles ORDER BY kind,name")] if role=="admin" else []
            return self.send_json(200, {"fields":profiles.FIELDS,"items":items})
        if path == "/api/v1/inventory":
            with database() as con:
                return self.send_json(200,inventory.compare(con))
        if path == "/api/v1/runtime-traces":
            with database() as con:
                rows = con.execute("SELECT * FROM runtime_traces ORDER BY recorded_at DESC LIMIT 100")
                return self.send_json(200,{"items":[{"sha256":r["digest"],"at":r["recorded_at"],**json.loads(r["evidence"])} for r in rows]})
        if path == "/api/v1/integrations":
            with database() as con:
                return self.send_json(200, {"items": [dict(r) for r in con.execute("SELECT h.*, k.last_seen AS collected_at FROM host_integrations h LEFT JOIN collector_keys k ON k.integration=h.id ORDER BY host,kind,profile")]})
        if path == "/api/v1/session":
            return self.send_json(200, {
                "role": role,
                "mode": "laboratory",
                "can_create_observations": role == "admin",
                "can_read_audit": role == "admin",
                "tools_execution_enabled": role == "admin",
                "certificate_issuance_enabled": False,
            })
        if path == "/api/v1/cases":
            return self.send_json(200, CATALOG)
        if path == "/api/v1/assets":
            with database() as con:
                return self.send_json(200, {"assets": [dict(r) for r in con.execute("SELECT * FROM assets ORDER BY name")]})
        if path == "/api/v1/functions":
            with database() as con:
                return self.send_json(200, {"items": [dict(saved_recipe(con,k),name=v) for k,v in EXECUTABLE_TOOLS.items()]})
        if path == "/api/v1/tools/executable":
            return self.send_json(200, {"tools": [{"id": k, "name": v} for k, v in EXECUTABLE_TOOLS.items()]})
        if path == "/api/v1/executions":
            with database() as con:
                rows = con.execute("SELECT * FROM executions ORDER BY created DESC LIMIT 200").fetchall()
            return self.send_json(200, {"executions": [public_execution(r) for r in rows]})
        if path.startswith("/api/v1/executions/"):
            parts = path.split("/")
            if len(parts) >= 5 and EXEC_ID.fullmatch(parts[4]):
                if len(parts) == 6 and parts[5] == "evidence":
                    f = EVIDENCE / (parts[4] + ".json")
                    if not f.is_file():
                        return self.send_json(404, {"error": "sin evidencia"})
                    return self.send_json(200, json.loads(f.read_text()))
                item = execution(parts[4], with_results=True)
                return self.send_json(200, item) if item else self.send_json(404, {"error": "ejecución inexistente"})
        if path == "/api/v1/controls":
            with database() as con:
                records = con.execute("SELECT * FROM controls ORDER BY id DESC LIMIT 500").fetchall()
            return self.send_json(200, {"observations": [dict(r) for r in records]})
        if path == "/api/v1/audit":
            if role != "admin":
                return self.send_json(403, {"error": "acceso denegado"})
            with database() as con:
                records = con.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 500").fetchall()
            return self.send_json(200, {"events": [dict(r) for r in records]})
        return self.send_json(404, {"error": "ruta no encontrada"})

    def body(self):
        size = int(self.headers.get("Content-Length", "-1"))
        if not 0 < size <= MAX_REQUEST_BYTES * 64:
            raise ValueError("tamaño inválido")
        return self.rfile.read(size)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        parts = path.split("/")
        if path.startswith("/internal/v1/executions/") and len(parts) == 6 and parts[5] == "result":
            auth_header = self.headers.get("Authorization", "")
            try:
                state = ingest_result(parts[4], auth_header[7:] if auth_header.startswith("Bearer ") else "",
                                      self.body())
            except PermissionError:
                return self.send_json(403, {"error": "no autorizado"})
            except (ValueError, KeyError, json.JSONDecodeError) as exc:
                return self.send_json(400, {"error": str(exc)[:200]})
            return self.send_json(200, {"state": state})
        if re.fullmatch(r"/api/v1/integrations/[0-9]+/collect", path):
            iid = int(parts[4])
            try:
                with database() as con:
                    if not integrations.check_key(con,iid,self.headers.get("Authorization","")):
                        return self.send_json(403, {"error":"credencial de colector inválida"})
                    report = self.body()
                    con.execute("BEGIN IMMEDIATE")
                    if not integrations.check_key(con,iid,self.headers.get("Authorization","")):
                        return self.send_json(403, {"error":"credencial rotada"})
                    at = now()
                    result = integrations.ingest(con,iid,report,at,collected=True)
                    con.execute("UPDATE collector_keys SET last_seen=?, last_report=? WHERE integration=?",
                                (at,result["sha256"],iid))
                    audit(con,"integration.collected",str(iid),"collector:"+str(iid))
                return self.send_json(200,result)
            except (ValueError, KeyError) as exc:
                return self.send_json(400, {"error":str(exc)[:200]})
        role = self.auth(("admin",))
        if not role:
            return
        role = getattr(self,"principal",role)
        try:
            if path == "/api/v1/setup-profiles":
                obj = json.loads(self.body())
                with database() as con:
                    con.execute("BEGIN IMMEDIATE")
                    item = profiles.save(con,obj)
                    audit(con,"profile.saved",item["kind"]+"/"+item["name"],role)
                return self.send_json(200,item)
            if path == "/api/v1/functions":
                data = json.loads(self.body())
                item = recipes.recipe(data.get("tool"), data.get("timeout"), data.get("unbuffered", False))
                with database() as con:
                    con.execute("INSERT OR REPLACE INTO function_settings VALUES (?,?,?)", (item["tool"],item["timeout"],item["unbuffered"]))
                    audit(con, "function.updated", item["tool"], role)
                return self.send_json(200, item)
            if path == "/api/v1/reschedule":
                data = json.loads(self.body())
                due = recipes.future(data.get("due")) if not data.get("cancel") else None
                with database() as con:
                    con.execute("BEGIN IMMEDIATE")
                    row = con.execute("SELECT state FROM executions WHERE id=?", (data.get("id"),)).fetchone()
                    if not row or row["state"] != "scheduled":
                        raise ValueError("La evaluación ya comenzó o no existe")
                    if due is None:
                        con.execute("UPDATE executions SET state='cancelled',finished=? WHERE id=?", (now(),data["id"]))
                    else:
                        con.execute("UPDATE execution_settings SET due=? WHERE id=?", (due,data["id"]))
                        if data.get("series"):
                            cadence = data.get("cadence","once")
                            if cadence not in ("daily","weekly","once"):
                                raise ValueError("Frecuencia inválida")
                            con.execute("UPDATE recurrence SET anchor=?,cadence=? WHERE eid=?",(due,cadence,data["id"]))
                    audit(con, "execution.rescheduled", data["id"], role)
                return self.send_json(200, {"due": due})
            if path == "/api/v1/inventory":
                with database() as con:
                    inventory.save(con,json.loads(self.body()),now())
                    audit(con,"inventory.updated","expected_assets",role)
                return self.send_json(200,{"saved":True})
            if path == "/api/v1/runtime-traces":
                payload = json.loads(self.body())
                if not isinstance(payload,dict) or not isinstance(payload.get("execution"),str):
                    raise ValueError("Evidencia de ejecución inválida")
                with database() as con:
                    result = runtime_trace.reconcile(con,payload,now())
                    audit(con,"runtime.reconciled",result["sha256"],role)
                return self.send_json(201,result)
            if re.fullmatch(r"/api/v1/integrations/[0-9]+/collector-key", path):
                with database() as con:
                    key = integrations.rotate_key(con,int(parts[4]))
                    audit(con,"integration.key_rotated",parts[4],role)
                return self.send_json(201,{"token":key})
            if path == "/api/v1/integrations":
                with database() as con:
                    iid = integrations.configure(con, json.loads(self.body()))
                    audit(con, "integration.configured", str(iid), role)
                return self.send_json(201, {"id": iid})
            if re.fullmatch(r"/api/v1/integrations/[0-9]+/test", path):
                report = self.body()
                with database() as con:
                    con.execute("BEGIN IMMEDIATE")
                    try:
                        # Forzar validación completa incluso si coincide con una carga anterior.
                        con.execute("UPDATE host_integrations SET digest=NULL WHERE id=?", (int(parts[4]),))
                        result = integrations.ingest(con, int(parts[4]), report, now())
                    finally:
                        con.rollback()
                return self.send_json(200, result)
            if re.fullmatch(r"/api/v1/integrations/[0-9]+/report", path):
                report = self.body()
                with database() as con:
                    con.execute("BEGIN IMMEDIATE")
                    result = integrations.ingest(con, int(parts[4]), report, now())
                    audit(con, "integration.report", parts[4], role)
                return self.send_json(200, result)
            if path == "/api/v1/assets":
                return self.send_json(201, add_asset(json.loads(self.body()).get("name"), role))
            if path.startswith("/api/v1/assets/") and parts[4].isdigit():
                set_asset_authorization(int(parts[4]), bool(json.loads(self.body()).get("authorized")), role)
                return self.send_json(200, {"ok": True})
            if path == "/api/v1/executions":
                data = json.loads(self.body())
                return self.send_json(201, create_execution(data.get("tool"), data.get("assets"), role, data.get("due"),data.get("cadence","once")))
        except (ValueError, json.JSONDecodeError) as exc:
            return self.send_json(400, {"error": str(exc)[:200]})
        if path != "/api/v1/controls":
            return self.send_json(404, {"error": "ruta no encontrada"})
        try:
            size = int(self.headers.get("Content-Length", "-1"))
            if not 0 < size <= MAX_REQUEST_BYTES:
                return self.send_json(413, {"error": "tamaño inválido"})
            data = json.loads(self.rfile.read(size))
            record = record_observation(data)
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return self.send_json(400, {"error": str(exc)})
        with database() as con:
            cursor = con.execute(
                "INSERT INTO controls (asset,control,expected,observed,status,evidence,source,observed_at) VALUES (?,?,?,?,?,?,?,?)",
                record)
            con.execute("INSERT INTO audit (action,resource,actor,at) VALUES (?,?,?,?)",
                        ("observation.created", str(cursor.lastrowid), role, now()))
            item_id = cursor.lastrowid
        return self.send_json(201, {"id": item_id, "status": record[4],
                                    "warning": "observación declarada; no verificada automáticamente"})

def main():
    if len(os.environ.get("ARGUS_API_TOKEN", "")) < 20:
        raise SystemExit("ARGUS_API_TOKEN debe contener al menos 20 caracteres")
    with database():
        pass
    host = os.environ.get("ARGUS_HOST", "127.0.0.1")
    port = int(os.environ.get("ARGUS_PORT", "18082"))
    print(f"ARGUS MVP en {host}:{port} (solo laboratorio)", flush=True)
    ThreadingHTTPServer((host, port), Handler).serve_forever()

if __name__ == "__main__":
    main()
