"""Core HTTP de la PoC. Acceso solo por port-forward local; NO publicar en Internet."""
from __future__ import annotations

import json
import os
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import architecture, catalog, data, engines, reporting

HERE = Path(__file__).parent
EID = re.compile(r"^ev-[a-f0-9]{20}$")
PATH_EVAL = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})$")
PATH_CANCEL = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/cancel$")
PATH_INSIGHTS = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/insights$")
PATH_ART = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/artifacts/(cdxgen|semgrep|trivy)$")
PATH_INTERNAL_ART = re.compile(r"^/internal/artifact/(ev-[a-f0-9]{20})/cdxgen$")
PATH_INPUT = re.compile(r"^/internal/input/(ev-[a-f0-9]{20})$")
PATH_RESULT = re.compile(r"^/internal/result/(ev-[a-f0-9]{20})/(cdxgen|semgrep|trivy)$")
PATH_NORMALIZED = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/normalized$")
PATH_ARCH = re.compile(r"^/api/architectures/(cat-[a-f0-9]{20})$")
PATH_REPORT = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/reports/(ejecutivo|tecnico|remediacion)$")


class Handler(BaseHTTPRequestHandler):
    server_version = "OMEGA-v2-PoC"
    sys_version = ""

    def reply(self, code: int, content: bytes, kind: str = "application/json; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'self'; script-src 'self'; "
                         "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(content)

    def json(self, code: int, obj: dict | list) -> None:
        self.reply(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def fail(self, status: int, message: str) -> None:
        self.json(status, {"error": message})

    def read_body(self, limit: int) -> bytes:
        try:
            size = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            raise ValueError("Content-Length inválido")
        if not (0 <= size <= limit):
            raise ValueError("Tamaño de solicitud inválido")
        body = self.rfile.read(size)
        if len(body) != size:
            raise ValueError("Contenido incompleto")
        return body

    def authorized(self, eid: str) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or not data.authenticated(eid, auth[7:]):
            self.fail(HTTPStatus.FORBIDDEN, "Autorización interna inválida")
            return False
        return True

    def browser_request(self) -> bool:
        # Cabecera no enviable por formularios cross-site; sin CORS.
        if self.headers.get("X-OMEGA-CSRF") != "1":
            self.fail(HTTPStatus.FORBIDDEN, "Solicitud de navegador no autorizada")
            return False
        origin = self.headers.get("Origin")
        host = self.headers.get("Host")
        if origin and host and origin not in ("http://" + host, "https://" + host):
            self.fail(HTTPStatus.FORBIDDEN, "Origen no autorizado")
            return False
        return True

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        try:
            if path == "/salud":
                return self.json(200, {"status": "ok", "component": "omega-v2-core",
                                       "release": os.getenv("OMEGA_RELEASE", "development")})
            if path == "/api/version":
                return self.json(200, {"product": "OMEGA", "major": 2,
                                       "release": os.getenv("OMEGA_RELEASE", "development"),
                                       "ui": "security-workspace-v2",
                                       "engines": engines.enabled_names(),
                                       "trivy_snapshot": ((engines.manifest().get("trivy") or {}).get("created"))})
            if path == "/api/catalog":
                return self.json(200, {"nodes": catalog.nodes()})
            if m := PATH_ARCH.fullmatch(path):
                diagram = architecture.get(m[1])
                return self.json(200, diagram) if diagram else self.fail(404, "Repositorio no encontrado")
            if path == "/":
                self.send_response(302)
                self.send_header("Location", "/v2")
                self.end_headers()
                return
            if path in ("/v2", "/v2/client.js", "/v2/style.css"):
                name = {"/v2": "index.html", "/v2/client.js": "client.js",
                        "/v2/style.css": "style.css"}[path]
                mime = "text/html; charset=utf-8" if name.endswith(".html") else (
                    "text/javascript; charset=utf-8" if name.endswith(".js") else "text/css; charset=utf-8")
                return self.reply(200, (HERE / name).read_bytes(), mime)
            if path == "/api/evaluations":
                return self.json(200, {"evaluations": data.list_evaluations()})
            if path == "/api/dashboard":
                return self.json(200, data.dashboard())
            if m := PATH_INSIGHTS.fullmatch(path):
                result = data.insights(m[1])
                return self.json(200, result) if result else self.fail(404, "Evaluación no encontrada")
            if m := PATH_NORMALIZED.fullmatch(path):
                result = reporting.analyze(m[1])
                return self.json(200, result) if result else self.fail(404, "Evaluación no encontrada")
            if m := PATH_REPORT.fullmatch(path):
                result = reporting.report(m[1], m[2])
                if not result:
                    return self.fail(404, "Evaluación no encontrada")
                if urlsplit(self.path).query == "format=json":
                    return self.json(200, result)
                return self.reply(200, reporting.as_html(result), "text/html; charset=utf-8")
            if m := PATH_EVAL.fullmatch(path):
                result = data.get(m[1])
                return self.json(200, result) if result else self.fail(404, "Evaluación no encontrada")
            if m := PATH_ART.fullmatch(path):
                try:
                    content = data.artifact_bytes(m[1], m[2])
                except ValueError:
                    return self.fail(404, "Artefacto no encontrado")
                return self.reply(200, content, "application/json")
            if m := PATH_INPUT.fullmatch(path):
                if not self.authorized(m[1]):
                    return
                return self.reply(200, data.input_bytes(m[1]), "application/zip")
            if m := PATH_INTERNAL_ART.fullmatch(path):
                if not self.authorized(m[1]):
                    return
                try:
                    raw = data.artifact_bytes(m[1], "cdxgen")
                except ValueError:
                    return self.fail(409, "SBOM requerido no disponible")
                return self.reply(200, raw)
            return self.fail(404, "Ruta inexistente")
        except (OSError, ValueError, json.JSONDecodeError):
            return self.fail(500, "No se pudo recuperar el recurso")

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        try:
            if m := PATH_RESULT.fullmatch(path):
                if not self.authorized(m[1]):
                    return
                payload = self.read_body(data.MAX_RESULT)
                sha = data.store_result(m[1], m[2], payload)
                return self.json(200, {"sha256": sha})
            if not self.browser_request():
                return
            if path == "/api/upload":
                if self.headers.get("Content-Type", "").split(";")[0] != "application/zip":
                    return self.fail(415, "Se espera un archivo ZIP")
                payload = self.read_body(data.MAX_ZIP)
                src = data.store_input(payload)
                return self.json(201, {"input_id": src})
            if m := PATH_ARCH.fullmatch(path):
                if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                    return self.fail(415, "Se espera JSON")
                obj=json.loads(self.read_body(256*1024))
                if not isinstance(obj,dict):
                    return self.fail(400, "Solicitud inválida")
                try:
                    saved=architecture.save(m[1],obj.get("revision"),obj)
                except architecture.RevisionConflict as exc:
                    return self.fail(409,str(exc))
                return self.json(200,saved)
            if path == "/api/catalog":
                if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                    return self.fail(415, "Se espera JSON")
                obj = json.loads(self.read_body(4096))
                if not isinstance(obj, dict):
                    return self.fail(400, "Solicitud inválida")
                item = catalog.add(str(obj.get("kind", "")), obj.get("name"),
                                   obj.get("parent_id"))
                return self.json(201, {"node": item})
            if path == "/api/evaluations":
                if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                    return self.fail(415, "Se espera JSON")
                obj = json.loads(self.read_body(8192))
                if not isinstance(obj, dict):
                    return self.fail(400, "Solicitud inválida")
                repository_id = obj.get("repository_id")
                if repository_id is not None and not isinstance(repository_id, str):
                    return self.fail(400, "Identificador de repositorio inválido")
                eid = data.create(str(obj.get("input_id", "")), str(obj.get("priority", "")),
                                  repository_id=repository_id)
                return self.json(201, {"id": eid, "state": "queued"})
            if m := PATH_CANCEL.fullmatch(path):
                if data.get(m[1]) is None:
                    return self.fail(404, "Evaluación inexistente")
                changed = data.cancel(m[1])
                return self.json(200, {"requested": changed, "state": data.state(m[1])})
            return self.fail(404, "Ruta inexistente")
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            # Los errores de entrada pueden comunicarse; no retornar rutas ni secretos.
            message = str(exc)
            if "ZIP" in message or "Prioridad" in message or "Fuente" in message or "solicitud" in message:
                return self.fail(400, message)
            return self.fail(400, "Datos inválidos")

    def log_message(self, fmt: str, *args: object) -> None:
        print("OMEGA HTTP:", fmt % args, flush=True)


def main() -> None:
    data.initialize()
    server = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
    print("OMEGA v2 Core: local only, do not publish without authentication", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
