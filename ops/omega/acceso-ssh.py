"""Acceso de laboratorio a través de sockets privados del usuario SSH del entorno de despliegue."""
import hashlib
import http.client
import json
import os
import secrets
import socketserver
import sys
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path.home() / ".local/share/omega-acceso"
PUBLIC_PORTS = {"omega3": 8085}
TARGETS = {"omega3": (18085, 28082)}
MIB = 1024 * 1024
# Tope de cuerpo por aplicación. OMEGA acepta ZIP y tar.gz de hasta 600 MiB (data.MAX_ZIP).
LIMITS = {"omega3": 600 * MIB}
# Por encima de este tamaño el cuerpo de OMEGA se reenvía en trozos, sin cargarlo en memoria.
STREAM_FROM = 1 * MIB
# Procesar un ZIP grande en el Core puede tardar más que el tiempo de espera de respuesta normal.
UPSTREAM_TIMEOUT = {"omega3": 900}
HOP = {"connection","keep-alive","transfer-encoding","content-length","host","upgrade","proxy-authorization","accept-encoding"}
class LimitedReader:
    """Entrega al cliente HTTP solo los bytes declarados por el navegador, leyendo del socket por trozos."""
    def __init__(self, raw, remaining):
        self.raw = raw
        self.remaining = remaining

    def read(self, size=-1):
        if self.remaining <= 0:
            return b""
        want = self.remaining if size is None or size < 0 else min(size, self.remaining)
        chunk = self.raw.read(want)
        if not chunk:
            raise OSError("el cliente cortó la subida")
        self.remaining -= len(chunk)
        return chunk

class Handler(BaseHTTPRequestHandler):
    def audit(self, event, **fields):
        # No URL, query, headers, body, credentials or exception messages.
        print(json.dumps({"event": event, "request_id": self.request_id,
                          "method": self.command, "route_hash": self.route_hash,
                          "elapsed_ms": round((time.monotonic()-self.started)*1000),
                          **fields}), file=sys.stderr, flush=True)

    def send_response(self, code, message=None):
        super().send_response(code, message)
        if hasattr(self, "request_id"):
            self.response_started = True
            self.send_header("X-Request-ID", self.request_id)
            self.audit("response", status=code)

    def log_message(self, *_):
        pass

    def send_body(self, code, body, headers):
        self.send_response(code)
        for k,v in headers:
            if k.lower() not in HOP:
                self.send_header(k,v)
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def forward(self):
        app = self.server.app
        self.request_id = secrets.token_hex(16)
        self.route_hash = hashlib.sha256(self.path.split("?", 1)[0].encode()).hexdigest()[:16]
        self.started = time.monotonic()
        self.response_started = False
        phase = "client_input"
        local, upstream = TARGETS[app]
        host = self.headers.get("Host","")
        origin = self.headers.get("Origin")
        public_entry = (self.command == "GET" and self.path in ("/", "/v3")
                        and self.headers.get("Sec-Fetch-Mode") == "navigate"
                        and self.headers.get("Sec-Fetch-Dest") == "document")
        ports = {local, PUBLIC_PORTS[app]}
        hosts = {f"{name}:{port}" for name in ("localhost", "127.0.0.1") for port in ports}
        if host not in hosts or (origin and origin != "http://"+host) or (self.headers.get("Sec-Fetch-Site")=="cross-site" and not public_entry):
            return self.send_error(403)
        if not self.path.startswith("/") or self.path.startswith("//") or self.headers.get("Transfer-Encoding"):
            return self.send_error(400)
        try:
            try:
                length = int(self.headers.get("Content-Length","0"))
            except ValueError:
                return self.send_error(400)
            if not 0 <= length <= LIMITS[app]:
                return self.send_error(413)
            headers = {k:v for k,v in self.headers.items() if k.lower() not in HOP}
            headers["Host"] = f"127.0.0.1:{upstream}"
            if origin:
                headers["Origin"] = "http://"+headers["Host"]
            path = "/v3" if self.path == "/" else self.path
            streaming = (length > STREAM_FROM
                         and path.split("?",1)[0] != "/api/session")
            body = None if streaming or not length else self.rfile.read(length)
            if self.command=="POST" and path == "/api/session":
                if self.headers.get("X-OMEGA-CSRF")!="1" or length>2048:
                    return self.send_error(403)
                credentials = json.loads(body or b"{}")
                if isinstance(credentials, dict) and {k: v for k, v in credentials.items() if not (k == "code" and not str(v).strip())} == {"username":"admin","password":"admin"}:
                    secret=(ROOT/"omega-password").read_text().strip()
                    body=json.dumps({"username":"ssh.local","password":secret}).encode()
            phase = "upstream"
            conn=http.client.HTTPConnection("127.0.0.1",upstream,timeout=UPSTREAM_TIMEOUT[app])
            try:
                if streaming:
                    conn.blocksize = MIB
                    headers["Content-Length"] = str(length)
                    body = LimitedReader(self.rfile, length)
                headers["X-Request-ID"] = self.request_id
                # Only retry a bodyless GET before receiving response headers.
                attempts = 2 if self.command == "GET" and length == 0 else 1
                for attempt in range(attempts):
                    try:
                        conn.request(self.command,path,body=body,headers=headers)
                        resp=conn.getresponse()
                        break
                    except (ConnectionRefusedError, ConnectionResetError, http.client.RemoteDisconnected):
                        if attempt + 1 == attempts:
                            raise
                        self.audit("upstream_retry", attempt=attempt+1)
                        conn.close()
                        time.sleep(0.2)
                        conn=http.client.HTTPConnection("127.0.0.1",upstream,timeout=UPSTREAM_TIMEOUT[app])
                phase = "upstream_body"
                result=resp.read()
                if self.command=="GET" and path.split("?",1)[0]=="/v3" and resp.status==200:
                    result=result.replace(b'id="omega-v3"', b'id="omega-v3" data-ssh="true"', 1)
                phase = "client_response"
                self.send_body(resp.status,result,resp.getheaders())
            finally:
                conn.close()
        except (OSError,ValueError,http.client.HTTPException) as exc:
            self.audit("proxy_error", phase=phase, error_type=type(exc).__name__,
                       response_started=self.response_started)
            if self.response_started or phase == "client_response":
                self.close_connection = True
                return
            code = 400 if phase == "client_input" else (504 if isinstance(exc, TimeoutError) else 502)
            try:
                self.send_error(code)
            except OSError:
                self.close_connection = True

    do_GET=forward
    do_POST=forward

class Server(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
    daemon_threads=True
    request_queue_size = 128

class LocalServer(socketserver.ThreadingTCPServer):
    """El cliente TCP debe pertenecer al mismo usuario que el socket Unix privado."""
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def verify_request(self, request, client_address):
        if client_address[0] != "127.0.0.1":
            return False
        # El reenvío SSH abre el extremo cliente en el host como el usuario autenticado.
        # Leer ambos extremos de la conexión establecida. Un puerto solo no identifica al cliente.
        for family, address in (("tcp", "0100007F"), ("tcp6", "0000000000000000FFFF00000100007F")):
            local = f"{address}:{client_address[1]:04X}"
            remote = f"{address}:{request.getsockname()[1]:04X}"
            try:
                with open("/proc/net/" + family, encoding="ascii") as sockets:
                    for line in sockets:
                        fields = line.split()
                        if fields[1:4] == [local, remote, "01"]:
                            return int(fields[7]) == os.getuid()
            except (OSError, ValueError):
                continue
        return False

if __name__=="__main__":
    app=sys.argv[1]
    if app not in TARGETS:
        sys.exit(2)
    os.umask(0o077)
    if sys.argv[2:] == ["--local"]:
        with LocalServer(("127.0.0.1", PUBLIC_PORTS[app]), Handler) as server:
            server.app = app
            server.serve_forever()
        sys.exit(0)
    path=ROOT/(app+".sock")
    path.unlink(missing_ok=True)
    with Server(str(path),Handler) as server:
        server.app=app
        server.serve_forever()
