"""ARGUS Blue | API y consola de laboratorio con datos propios y motores deshabilitados."""
import hmac
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent
CATALOG = json.loads((BASE / "catalog" / "cases.json").read_text(encoding="utf-8"))
DB = Path(os.environ.get("ARGUS_DB", str(BASE / "data" / "argus.sqlite")))
MAX_REQUEST_BYTES = 16384
VALID_STATUSES = ("ok", "deviation", "error", "not_evaluated")
CRITICALITIES = ("critical", "high", "medium", "low")
STATIC_FILES = {
    "/": ("web/index.html", "text/html; charset=utf-8"),
    "/admin": ("web/index.html", "text/html; charset=utf-8"),
    "/assets/app.css": ("web/app.css", "text/css; charset=utf-8"),
    "/assets/app.js": ("web/app.js", "application/javascript; charset=utf-8"),
}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; "
       "connect-src 'self'; img-src 'self' data:; font-src 'none'; "
       "base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'")

def now():
    return datetime.now(timezone.utc).isoformat()

@contextmanager
def database():
    DB.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(DB), timeout=10)
    con.row_factory = sqlite3.Row
    try:
        con.execute("""CREATE TABLE IF NOT EXISTS controls (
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
        con.execute("""CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            resource TEXT NOT NULL,
            actor TEXT NOT NULL,
            at TEXT NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS baselines (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset TEXT NOT NULL,
            control TEXT NOT NULL,
            expected TEXT NOT NULL,
            owner TEXT NOT NULL,
            criticality TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(asset, control)
        )""")
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

def check_token(header, allowed=("admin", "viewer")):
    if not header.startswith("Bearer "):
        return None
    supplied = header[len("Bearer "):]
    for role, name in (("admin", "ARGUS_API_TOKEN"), ("viewer", "ARGUS_VIEW_TOKEN")):
        expected = os.environ.get(name, "")
        if role in allowed and len(expected) >= 20 and hmac.compare_digest(expected, supplied):
            return role
    return None

def required_string(obj, field, limit=200):
    value = obj.get(field)
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= limit:
        raise ValueError("Campo inválido: " + field)
    return value.strip()

def record_observation(data):
    if not isinstance(data, dict):
        raise ValueError("Se requiere objeto JSON")
    asset, control, expected, source = (
        required_string(data, field) for field in ("asset", "control", "expected", "source")
    )
    status = data.get("status")
    if status not in VALID_STATUSES:
        raise ValueError("Estado inválido")
    observed = data.get("observed", "")
    evidence = data.get("evidence", "")
    if not isinstance(observed, str) or len(observed) > 2000:
        raise ValueError("observed inválido")
    if not isinstance(evidence, str) or len(evidence) > 4096:
        raise ValueError("evidence inválida")
    if status in ("ok", "deviation") and (not observed.strip() or not evidence.strip()):
        raise ValueError("ok/deviation requieren observed y evidence")
    return (asset, control, expected, observed.strip(), status,
            evidence.strip(), source, now())

def record_baseline(data):
    if not isinstance(data, dict):
        raise ValueError("Se requiere objeto JSON")
    asset, control, expected, owner = (
        required_string(data, field) for field in ("asset", "control", "expected", "owner")
    )
    criticality = data.get("criticality")
    if criticality not in CRITICALITIES:
        raise ValueError("Criticidad inválida")
    return (asset, control, expected, owner, criticality, now(), now())

def baseline_snapshot(con):
    rows = con.execute("""
        SELECT b.*, o.status AS observed_status,
               o.observed AS latest_observed, o.observed_at, o.source,
               o.id AS observation_id
        FROM baselines b
        LEFT JOIN controls o ON o.id = (
            SELECT MAX(c.id) FROM controls c
            WHERE c.asset=b.asset AND c.control=b.control
        )
        ORDER BY b.active DESC, b.id DESC LIMIT 500
    """).fetchall()
    return [dict(r) for r in rows]

def baseline_summary(rows):
    active = [x for x in rows if x["active"] == 1]
    counts = {k: 0 for k in VALID_STATUSES}
    for item in active:
        counts[item["observed_status"] or "not_evaluated"] += 1
    return {
        "registered": len(rows),
        "active": len(active),
        "inactive": len(rows) - len(active),
        "observed": len(active) - counts["not_evaluated"],
        "by_status": counts,
        "basis": "Última observación registrada, sin validación técnica automática",
        "source": "manual",
    }

def audit(con, action, resource, actor):
    con.execute("INSERT INTO audit (action,resource,actor,at) VALUES (?,?,?,?)",
                (action, str(resource), actor, now()))

class Handler(BaseHTTPRequestHandler):
    server_version = "ARGUS/0.2"

    def log_message(self, fmt, *args):
        # Evitar cuerpos, tokens y query strings en registros.
        print(now(), self.client_address[0], fmt % args, flush=True)

    def headers_common(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

    def send_bytes(self, code, body, media_type):
        self.send_response(code)
        self.send_header("Content-Type", media_type)
        self.headers_common()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, code, body):
        self.send_bytes(code, json.dumps(body, ensure_ascii=False).encode("utf-8"),
                        "application/json; charset=utf-8")

    def auth(self, roles=("admin", "viewer")):
        role = check_token(self.headers.get("Authorization", ""))
        if not role:
            self.send_json(401, {"error": "no autorizado"})
        elif role not in roles:
            self.send_json(403, {"error": "acceso denegado"})
            return None
        return role

    def json_body(self):
        try:
            size = int(self.headers.get("Content-Length", "-1"))
        except (ValueError, TypeError):
            size = -1
        if not 0 < size <= MAX_REQUEST_BYTES:
            raise ValueError("tamaño inválido")
        try:
            return json.loads(self.rfile.read(size).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("JSON inválido") from exc

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in STATIC_FILES:
            filename, content_type = STATIC_FILES[path]
            try:
                body = (BASE / filename).read_bytes()
                return self.send_bytes(200, body, content_type)
            except FileNotFoundError:
                return self.send_json(503, {"error": "interfaz no disponible"})
        if path == "/healthz":
            return self.send_json(200, {"service": "argus", "state": "up",
                                        "note": "solo Core, no verifica integraciones externas"})
        role = self.auth()
        if not role:
            return
        if path == "/api/v1/session":
            return self.send_json(200, {
                "role": role,
                "permissions": ["read", "write", "audit"] if role == "admin" else ["read"],
                "auth": "lab_token",
                "warning": "No es SSO corporativo; no atribuye identidad individual",
            })
        if path == "/api/v1/cases":
            return self.send_json(200, CATALOG)
        if path == "/api/v1/system":
            return self.send_json(200, {
                "release": "lab-console",
                "authentication": "lab_token",
                "data_source": "manual",
                "engines_active": 0,
                "automatic_checks": False,
                "certificate_issuance": False,
                "service": "argus-core",
            })
        if path == "/api/v1/controls":
            with database() as con:
                records = con.execute(
                    "SELECT * FROM controls ORDER BY id DESC LIMIT 500"
                ).fetchall()
            return self.send_json(200, {"observations": [dict(r) for r in records]})
        if path == "/api/v1/baselines":
            with database() as con:
                items = baseline_snapshot(con)
            return self.send_json(200, {"baselines": items, "source": "manual"})
        if path == "/api/v1/summary":
            with database() as con:
                items = baseline_snapshot(con)
                recent = con.execute(
                    "SELECT COUNT(*) FROM controls"
                ).fetchone()[0]
            return self.send_json(200, {**baseline_summary(items),
                                        "observations_total": recent})
        if path == "/api/v1/audit":
            if role != "admin":
                return self.send_json(403, {"error": "acceso denegado"})
            with database() as con:
                records = con.execute(
                    "SELECT * FROM audit ORDER BY id DESC LIMIT 500"
                ).fetchall()
            return self.send_json(200, {"events": [dict(r) for r in records]})
        return self.send_json(404, {"error": "ruta no encontrada"})

    def do_POST(self):
        role = self.auth(("admin",))
        if not role:
            return
        if self.path not in ("/api/v1/controls", "/api/v1/baselines"):
            return self.send_json(404, {"error": "ruta no encontrada"})
        try:
            data = self.json_body()
            if self.path == "/api/v1/controls":
                record = record_observation(data)
                with database() as con:
                    cur = con.execute(
                        "INSERT INTO controls "
                        "(asset,control,expected,observed,status,evidence,source,observed_at) "
                        "VALUES (?,?,?,?,?,?,?,?)", record
                    )
                    audit(con, "observation.created", cur.lastrowid, role)
                return self.send_json(201, {
                    "id": cur.lastrowid, "status": record[4],
                    "warning": "observación declarada; no verificada automáticamente",
                })
            record = record_baseline(data)
            with database() as con:
                cur = con.execute(
                    "INSERT INTO baselines "
                    "(asset,control,expected,owner,criticality,created_at,updated_at) "
                    "VALUES (?,?,?,?,?,?,?)", record
                )
                audit(con, "baseline.created", cur.lastrowid, role)
            return self.send_json(201, {
                "id": cur.lastrowid, "warning": "baseline declarada manualmente",
            })
        except sqlite3.IntegrityError:
            return self.send_json(409, {"error": "Ya existe ese control para el activo"})
        except ValueError as exc:
            return self.send_json(400, {"error": str(exc)})

    def do_PUT(self):
        role = self.auth(("admin",))
        if not role:
            return
        match = re.fullmatch(r"/api/v1/baselines/([1-9][0-9]*)", self.path)
        if not match:
            return self.send_json(404, {"error": "ruta no encontrada"})
        try:
            data = self.json_body()
            if not isinstance(data, dict) or type(data.get("active")) is not bool:
                raise ValueError("Se requiere active: true/false")
        except ValueError as exc:
            return self.send_json(400, {"error": str(exc)})
        baseline_id = int(match.group(1))
        with database() as con:
            cur = con.execute(
                "UPDATE baselines SET active=?, updated_at=? WHERE id=?",
                (1 if data["active"] else 0, now(), baseline_id)
            )
            if cur.rowcount:
                audit(con, "baseline.enabled" if data["active"] else "baseline.disabled",
                      baseline_id, role)
        if not cur.rowcount:
            return self.send_json(404, {"error": "control no encontrado"})
        return self.send_json(200, {"id": baseline_id, "active": data["active"]})

def main():
    admin = os.environ.get("ARGUS_API_TOKEN", "")
    viewer = os.environ.get("ARGUS_VIEW_TOKEN", "")
    if len(admin) < 20:
        raise SystemExit("ARGUS_API_TOKEN debe contener al menos 20 caracteres")
    if viewer and (len(viewer) < 20 or hmac.compare_digest(admin, viewer)):
        raise SystemExit("ARGUS_VIEW_TOKEN inválido o idéntico al de administración")
    with database():
        pass
    host = os.environ.get("ARGUS_HOST", "127.0.0.1")
    port = int(os.environ.get("ARGUS_PORT", "18082"))
    print(f"ARGUS Console en {host}:{port} (solo laboratorio)", flush=True)
    ThreadingHTTPServer((host, port), Handler).serve_forever()

if __name__ == "__main__":
    main()
