"""ARGUS MVP: consola web y observaciones Control Health manuales."""
import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone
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
    "/ui/app.js": ("web/app.js", "text/javascript; charset=utf-8"),
}
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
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
        if not role:
            self.send_json(401, {"error": "no autorizado"})
        return role

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in WEB_FILES:
            return self.send_static(path)
        if path == "/healthz":
            return self.send_json(200, {"service": "argus", "state": "up",
                                        "note": "no verifica integraciones externas"})
        role = self.auth()
        if not role:
            return
        if path == "/api/v1/session":
            return self.send_json(200, {
                "role": role,
                "mode": "laboratory",
                "can_create_observations": role == "admin",
                "can_read_audit": role == "admin",
                "tools_execution_enabled": False,
                "certificate_issuance_enabled": False,
            })
        if path == "/api/v1/cases":
            return self.send_json(200, CATALOG)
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

    def do_POST(self):
        role = self.auth(("admin",))
        if not role:
            return
        if self.path != "/api/v1/controls":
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
