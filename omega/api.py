"""Core HTTP de OMEGA. Acceso solo por port-forward local; NO publicar en Internet."""
from __future__ import annotations

import hmac
import json
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import alcance, analisis, approvals, config, architecture, auth, catalog, data, defectdojo, engines, excepciones, inteligencia, oidc, reporting, secretos

HERE = Path(__file__).parent
# Devuelto por cada grupo de rutas cuando la ruta no le corresponde.
SIN_ATENDER = object()
MOTOR = "(" + "|".join(re.escape(m) for m in data.MOTORS) + ")"
EID = re.compile(r"^ev-[a-f0-9]{20}$")
PATH_EVAL = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})$")
PATH_CANCEL = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/cancel$")
PATH_ART = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/artifacts/" + MOTOR + "$")
PATH_INTERNAL_ART = re.compile(r"^/internal/artifact/(ev-[a-f0-9]{20})/cdxgen$")
PATH_INPUT = re.compile(r"^/internal/input/(ev-[a-f0-9]{20})$")
PATH_RESULT = re.compile(r"^/internal/result/(ev-[a-f0-9]{20})/" + MOTOR + "$")
PATH_GATE = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/gate$")
PATH_NORMALIZED = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/normalized$")
PATH_ARCH = re.compile(r"^/api/architectures/(cat-[a-f0-9]{20})$")
PATH_ARCH_RECONCILE = re.compile(r"^/api/architectures/(cat-[a-f0-9]{20})/reconcile$")
PATH_REPO_ARCH = re.compile(r"^/api/v3/repositories/(cat-[a-f0-9]{20})/(architecture|diagrams)$")
PATH_REPORT = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/reports/(ejecutivo|tecnico|remediacion)$")
PATH_DRAFT = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/reports/(ejecutivo|tecnico|remediacion)/drafts$")
PATH_VERSION = re.compile(r"^/api/reports/(inf-[a-f0-9]{20})$")
PATH_VERSION_DOC = re.compile(r"^/api/reports/(inf-[a-f0-9]{20})/(html|pdf)$")
PATH_VERSION_ACTION = re.compile(r"^/api/reports/(inf-[a-f0-9]{20})/(submit|review|publish)$")
PATH_DOJO = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/defectdojo$")
PATH_DOJO_RESUMEN = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/defectdojo/resumen$")
PATH_USER = re.compile(r"^/api/users/([a-z][a-z0-9._-]{2,31})$")


class Handler(BaseHTTPRequestHandler):
    server_version = "OMEGA"
    sys_version = ""

    def reply(self, code: int, content: bytes, kind: str = "application/json; charset=utf-8",
              headers: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", kind)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if "Content-Security-Policy" not in (headers or {}):
            self.send_header("Content-Security-Policy",
                         f"default-src 'none'; style-src 'self' 'sha256-{reporting.REPORT_STYLE_HASH}'; script-src 'self' 'sha256-{reporting.FILTER_HASH}'; "
                         "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(content)

    def json(self, code: int, obj: dict | list, headers: dict | None = None) -> None:
        self.reply(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), headers=headers)

    def session_token(self) -> str | None:
        return auth.token_from_cookie(self.headers.get("Cookie"))

    def current_user(self) -> dict | None:
        if not hasattr(self, "_user"):
            self._user = auth.resolve(self.session_token())
        return self._user

    def require(self, permission: str) -> dict | None:
        """Devuelve el usuario si tiene el permiso; si no, responde 401/403."""
        user = self.current_user()
        if user is None:
            self.fail(HTTPStatus.UNAUTHORIZED, "Sesión requerida")
            return None
        if permission not in user["permissions"]:
            self.fail(HTTPStatus.FORBIDDEN, "Tu rol no permite esta acción")
            return None
        if not alcance.permite(user, self.path):
            self.fail(HTTPStatus.FORBIDDEN, "Tu alcance de productos y colecciones no incluye este recurso")
            return None
        return user

    def sso_page(self, message: str) -> None:
        import html as _html
        body = ("<!doctype html><html lang='es-AR'><head><meta charset='utf-8'><title>OMEGA · ingreso</title>"
                "<link rel='stylesheet' href='/v3/style.css'></head><body><h1>No se pudo ingresar</h1><p class='status'>"
                + _html.escape(message) + "</p><p><a href='/v3'>Volver a OMEGA</a></p></body></html>")
        self.reply(403, body.encode("utf-8"), "text/html; charset=utf-8")

    def json_body(self, limit: int) -> dict:
        if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            raise ValueError("Se espera JSON en la solicitud")
        obj = json.loads(self.read_body(limit))
        if not isinstance(obj, dict):
            raise ValueError("Formato de solicitud inválido")
        return obj

    def fail(self, status: int, message: str) -> None:
        self.json(status, {"error": message})

    def _body_size(self, limit: int) -> int:
        try:
            size = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            raise ValueError("Content-Length inválido")
        if not (0 <= size <= limit):
            raise ValueError("Tamaño de solicitud inválido")
        return size

    def read_body(self, limit: int) -> bytes:
        size = self._body_size(limit)
        body = self.rfile.read(size)
        if len(body) != size:
            raise ValueError("Contenido incompleto")
        return body

    def read_body_to_file(self, limit: int, dest: Path) -> None:
        """Escribe el cuerpo en disco por partes; no ocupa memoria del tamaño del ZIP."""
        remaining = self._body_size(limit)
        with dest.open("xb") as f:
            while remaining:
                chunk = self.rfile.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise ValueError("Contenido incompleto")
                f.write(chunk)
                remaining -= len(chunk)

    def reply_file(self, code: int, path: Path, kind: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(path.stat().st_size))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        with path.open("rb") as f:
            while chunk := f.read(1024 * 1024):
                self.wfile.write(chunk)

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
        parts = urlsplit(self.path)
        path, query = parts.path, parse_qs(parts.query)
        try:
            for grupo in (self._get_publico, self._get_internas, self._get_sesion, self._get_ajustes, self._get_compuerta, self._get_v3, self._get_catalogo, self._get_evaluaciones):
                if grupo(path, query) is not SIN_ATENDER:
                    return
            return self.fail(404, "Ruta inexistente")
        except (OSError, ValueError, json.JSONDecodeError):
            return self.fail(500, "No se pudo recuperar el recurso")

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        try:
            for grupo in (self._post_internas, self._post_sesion, self._post_ajustes, self._post_origen, self._post_catalogo, self._post_plan, self._post_evaluaciones, self._post_administracion, self._post_informes):
                if grupo(path) is not SIN_ATENDER:
                    return
            return self.fail(404, "Ruta inexistente")
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            # Los errores de entrada pueden comunicarse; no retornar rutas ni secretos.
            message = str(exc)
            if any(word in message for word in ("ZIP", "Prioridad", "Fuente", "solicitud",
                                                 "nombre", "Nombre", "Jerarquía", "Ya existe",
                                                 "Repositorio", "JSON")):
                return self.fail(400, message)
            return self.fail(400, "Datos inválidos")

    def _get_publico(self, path, query):
        """Páginas estáticas y estado."""
        if path == "/salud":
            return self.json(200, {"status": "ok", "component": "omega-v2-core",
                                   "release": config.RELEASE})
        if path == "/api/version":
            return self.json(200, {"product": "OMEGA", "major": 3,
                                   "release": config.RELEASE,
                                   "ui": "security-workspace-v2",
                                   "engines": engines.enabled_names(),
                                   "trivy_snapshot": ((engines.manifest().get("trivy") or {}).get("created"))})
        if path == "/":
            self.send_response(302)
            self.send_header("Location", "/v3")
            self.end_headers()
            return
        if path in ("/v3", "/v3/app.js", "/v3/style.css", "/v3/profiles.js", "/v3/pipeline.js", "/v3/arquitectura.js", "/v3/administracion.js", "/v3/excepciones.js"):
            name, mime = {"/v3/excepciones.js":("excepciones.js","text/javascript"),"/v3/administracion.js":("administracion.js","text/javascript"),"/v3/arquitectura.js":("arquitectura.js","text/javascript"),"/v3/pipeline.js":("pipeline.js","text/javascript"),"/v3/profiles.js":("profiles.js","text/javascript"),"/v3": ("home.html","text/html"), "/v3/app.js": ("app.js","text/javascript"), "/v3/style.css": ("style.css","text/css")}[path]
            return self.reply(200, (HERE / "web" / name).read_bytes(), mime + "; charset=utf-8")
        if path == "/v3/diagramas.css":
            from .web import report
            return self.reply(200, report.DIAGRAMAS_CSS.encode(), "text/css; charset=utf-8")
        if path == "/v2" or path.startswith("/v2/"):
            # La interfaz v2 se retiró: los marcadores viejos llegan a v3.
            self.send_response(302)
            self.send_header("Location", "/v3")
            self.end_headers()
            return
        return SIN_ATENDER

    def _get_internas(self, path, query):
        """Rutas internas: solo Jobs de transferencia con credencial de la evaluación."""
        # Rutas internas: solo Jobs de transferencia con credencial de la evaluación.
        if m := PATH_INPUT.fullmatch(path):
            if not self.authorized(m[1]):
                return
            src = data.input_source(m[1])
            if isinstance(src, bytes):
                return self.reply(200, src, "application/zip")
            return self.reply_file(200, src, "application/zip")
        if m := PATH_INTERNAL_ART.fullmatch(path):
            if not self.authorized(m[1]):
                return
            try:
                raw = data.artifact_bytes(m[1], "cdxgen")
            except ValueError:
                return self.fail(409, "SBOM requerido no disponible")
            return self.reply(200, raw)
        return SIN_ATENDER

    def _get_sesion(self, path, query):
        """Sesión y SSO."""
        if path == "/api/session":
            user = self.current_user()
            return self.json(200, user) if user else self.fail(401, "Sesión requerida")
        if path == "/api/oidc/status":
            return self.json(200, oidc.public_status())
        if path == "/api/oidc/login":
            try:
                target = oidc.authorize_url()
            except oidc.OidcError as exc:
                return self.sso_page(str(exc))
            self.send_response(302)
            state = parse_qs(urlsplit(target).query)["state"][0]
            secure = "; Secure" if urlsplit(oidc.config()["redirect_base"]).scheme == "https" else ""
            self.send_header("Set-Cookie", f"omega_oidc_state={state}; Path=/api/oidc/callback; HttpOnly; SameSite=Lax; Max-Age=600{secure}")
            self.send_header("Location", target)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        if path == "/api/oidc/callback":
            state = (query.get("state") or [""])[0]
            cookies = [part.strip().partition("=")[2] for part in self.headers.get("Cookie", "").split(";")
                       if part.strip().partition("=")[0] == "omega_oidc_state"]
            if len(cookies) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]{32}", state) or not hmac.compare_digest(cookies[0].encode(), state.encode()):
                return self.sso_page("La solicitud de ingreso no corresponde a esta sesión")
            if "error" in query:
                return self.sso_page("Entra ID rechazó el ingreso: " + (query.get("error") or [""])[0][:80])
            try:
                token, _user = oidc.complete((query.get("state") or [""])[0], (query.get("code") or [""])[0])
            except (oidc.OidcError, OSError, ValueError) as exc:
                message = str(exc) if isinstance(exc, oidc.OidcError) else "No se pudo completar el ingreso con Entra ID"
                return self.sso_page(message)
            self.send_response(302)
            self.send_header("Location", "/v3")
            self.send_header("Set-Cookie", "omega_oidc_state=; Path=/api/oidc/callback; HttpOnly; SameSite=Lax; Max-Age=0")
            self.send_header("Set-Cookie", auth.cookie_header(token, config.COOKIE_SECURE))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        if path == "/api/settings/sso":
            if self.require("ajustes"):
                return self.json(200, oidc.config())
            return
        return SIN_ATENDER

    def _get_ajustes(self, path, query):
        """Usuarios, ajustes y auditoría (todo lo demás requiere sesión)."""
        # Todo lo demás requiere sesión.
        if path == "/api/users":
            if self.require("usuarios"):
                return self.json(200, {"users": auth.users(), "roles": list(auth.ROLES)})
            return
        if path == "/api/settings/defectdojo":
            if self.require("leer"):
                return self.json(200, defectdojo.config())
            return
        if path == "/api/settings/git-tokens":
            # Solo estado (configurado o no) de cada repositorio programado; nunca el valor.
            if self.require("ajustes"):
                return self.json(200, {"repositorios": secretos.estado_git()})
            return
        if m := PATH_DOJO.fullmatch(path):
            if self.require("leer"):
                return self.json(200, {"sends": defectdojo.history(m[1]), "faltantes": defectdojo.faltantes_de(m[1])})
            return
        if m := PATH_DOJO_RESUMEN.fullmatch(path):
            if self.require("leer"):
                try:
                    return self.json(200, defectdojo.resumen(m[1]))
                except ValueError as exc:
                    return self.fail(409, str(exc))
            return
        if path == "/api/settings/inteligencia":
            if self.require("leer"):
                return self.json(200, inteligencia.status())
            return
        if path == "/api/audit":
            if self.require("auditoria"):
                return self.json(200, {"events": auth.audit_events()})
            return
        return SIN_ATENDER

    def _get_compuerta(self, path, query):
        """Compuerta de aprobación de una evaluación."""
        if m := PATH_GATE.fullmatch(path):
            from .web import pipeline
            header = self.headers.get("Authorization","")
            scope = pipeline.token_scope(header) if header else None
            if header and not scope:
                return self.fail(401,"Token de CI inválido")
            if not header and not self.require("leer"):
                return
            evaluation = data.get(m[1])
            if not evaluation or (scope and evaluation["repository_id"] != scope):
                return self.fail(404,"Evaluación inexistente")
            return self.json(200,pipeline.result(m[1]))
        if not self.require("leer"):
            return
        return SIN_ATENDER

    def _get_v3(self, path, query):
        """Pantallas de OMEGA v3."""
        if path == "/api/v3/pipeline":
            from .web import pipeline
            return self.json(200,{"evaluations":pipeline.history()})
        if path == "/api/v3/variants":
            from .web import variants
            return self.json(200, variants.listing())
        if path == "/api/v3/git-providers":
            from .web.git_source import allowed_providers
            return self.json(200, {"providers": allowed_providers()})
        if path == "/api/v3/schedules":
            from .web import schedules
            user=self.require("evaluar")
            if user:
                return self.json(200,{"items":schedules.listing(user["username"])})
            return
        if path == "/api/v3/decisions":
            return self.json(200, {"items":approvals.decisions()})
        if path == "/api/v3/exceptions":
            if not self.require("ver_excepciones"):
                return
            return self.json(200, {"items": excepciones.listado((query.get("repository") or [None])[0],
                                                               (query.get("state") or [None])[0]),
                                   "caps": excepciones.topes()})
        if path == "/api/v3/backlog":
            from .web.backlog import listing
            return self.json(200, {"items":listing()})
        if path == "/api/v3/findings-search":
            from .web.findings_search import search
            return self.json(200,search(query))
        if path == "/api/v3/controls":
            from .web.control_library import controls, recipes
            return self.json(200, {"controls":controls(product=query.get("product",[""])[0]),"recipes":recipes(),"pending_images":[label for motor,(label,_) in engines.extended.CATALOG.items() if motor not in engines.enabled_names()]})
        if path == "/api/v3/evaluations":
            with data.connect() as con:
                rows = con.execute("SELECT * FROM evaluation_display ORDER BY created DESC,id DESC")
                return self.json(200, {"evaluations":[data.public(row) for row in rows]})
        if path == "/api/v3/overview":
            from .web.portfolio import overview
            period = query.get("days", ["30"])[0]
            if period not in ("7","30","90"):
                return self.fail(400, "Período inválido")
            return self.json(200, overview(query.get("scope", [""])[0], int(period)))
        return SIN_ATENDER

    def _get_catalogo(self, path, query):
        """Catálogo y arquitecturas."""
        if path == "/api/catalog":
            return self.json(200, {"nodes": catalog.nodes(),"collections":catalog.portfolios(),"production_branches":catalog.production_branches()})
        if m := PATH_REPO_ARCH.fullmatch(path):
            from .web import arquitectura_vista
            eid = (query.get("evaluation") or [None])[0]
            if eid is not None and not EID.fullmatch(eid):
                return self.fail(400, "Evaluación inválida")
            try:
                if m[2] == "architecture":
                    result = arquitectura_vista.vista(m[1], eid)
                    return self.json(200, result) if result else self.fail(404, "Repositorio no encontrado")
                fragment = arquitectura_vista.diagramas(m[1], eid)
            except ValueError as exc:
                return self.fail(404, str(exc))
            if fragment is None:
                return self.fail(404, "Este repositorio todavía no tiene una evaluación con evidencia")
            return self.reply(200, fragment, "text/html; charset=utf-8")
        if m := PATH_ARCH.fullmatch(path):
            diagram = architecture.get(m[1])
            return self.json(200, diagram) if diagram else self.fail(404, "Repositorio no encontrado")
        return SIN_ATENDER

    def _get_evaluaciones(self, path, query):
        """Evaluaciones, informes y artefactos."""
        if path == "/api/evaluations":
            repo = (query.get("repository") or [None])[0]
            if repo is not None and not re.fullmatch(r"cat-[a-f0-9]{20}", repo):
                return self.fail(400, "Repositorio inválido")
            return self.json(200, {"evaluations": data.list_evaluations(repo)})
        if path == "/api/reports":
            return self.json(200, {"reports": approvals.listing(
                (query.get("evaluation") or [None])[0], (query.get("state") or [None])[0])})
        if m := PATH_VERSION.fullmatch(path):
            item = approvals.get(m[1], with_content=True)
            return self.json(200, item) if item else self.fail(404, "Versión inexistente")
        if m := PATH_VERSION_DOC.fullmatch(path):
            item = approvals.rendered(m[1])
            if not item:
                return self.fail(404, "Versión inexistente")
            if m[2] == "pdf":
                name = f"omega-{item['id']}-{item['report_type']}-v{item['approval_record']['version']}.pdf"
                return self.reply(200, reporting.as_pdf(item), "application/pdf",
                                  {"Content-Disposition": 'attachment; filename="' + name + '"'})
            return self.reply(200, reporting.as_html(item), "text/html; charset=utf-8")
        if m := re.fullmatch(r"/api/evaluations/(ev-[a-f0-9]{20})/runtime-contract",path):
            ev = data.get(m[1])
            if ev is None:
                return self.fail(404,"Evaluación inexistente")
            with data.connect() as con:
                row = con.execute("SELECT repository,revision,requested_ref FROM input_revisions WHERE input_id=?",
                                  (ev["input_id"],)).fetchone()
            return self.json(200,{"schema":"omega.runtime.v1","evaluation":ev["id"],
                "product":ev["product"],"component":ev["component"],"branch":row["requested_ref"] if row else ev["branch"],
                "repository":row["repository"] if row else None,"commit":row["revision"] if row else None,
                "state":ev["state"],"artifacts":ev["artifacts"]})
        if m := PATH_NORMALIZED.fullmatch(path):
            result = analisis.analyze(m[1])
            return self.json(200, result) if result else self.fail(404, "Evaluación no encontrada")
        if m := PATH_REPORT.fullmatch(path):
            result = None
            try:
                data.open_input(m[1]).close()
            except (OSError, ValueError):
                # El archivo analizado ya se borró: se sirve el último informe guardado.
                result = approvals.ultimo_contenido(m[1], m[2])
            result = result or reporting.report(m[1], m[2])
            if not result:
                return self.fail(404, "Evaluación no encontrada")
            fmt = (query.get("format") or ["html"])[0]
            if fmt == "json":
                return self.json(200, result)
            if fmt == "pdf":
                name = f"omega-{m[1]}-{m[2]}-borrador.pdf"
                return self.reply(200, reporting.as_pdf(result), "application/pdf",
                                  {"Content-Disposition": 'attachment; filename="' + name + '"'})
            if fmt == "v3" and m[2] == "tecnico":
                from .web import report
                headers = {"Content-Security-Policy": report.POLICY}
                if query.get("download") == ["1"]:
                    headers["Content-Disposition"] = f'attachment; filename="informe-omega-{m[1]}.html"'
                return self.reply(200, report.render(result), "text/html; charset=utf-8", headers)
            return self.reply(200, reporting.as_html(result), "text/html; charset=utf-8")
        if m := PATH_EVAL.fullmatch(path):
            result = data.get(m[1])
            if not result:
                return self.fail(404, "Evaluación no encontrada")
            with data.connect() as con:
                created = con.execute("SELECT actor FROM audit_log WHERE resource=? AND action='evaluacion.alta' ORDER BY id LIMIT 1", (m[1],)).fetchone()
            from .web.schedules import source_info
            result["revision"] = source_info(result["input_id"])
            result["requested_by"] = created["actor"] if created else None
            return self.json(200, result)
        if m := PATH_ART.fullmatch(path):
            try:
                content = data.artifact_bytes(m[1], m[2])
            except ValueError:
                return self.fail(404, "Artefacto no encontrado")
            return self.reply(200, content, "application/json")
        return SIN_ATENDER

    def _post_internas(self, path):
        """Resultado de un motor (Job con credencial de la evaluación)."""
        if m := PATH_RESULT.fullmatch(path):
            if not self.authorized(m[1]):
                return
            payload = self.read_body(data.MAX_RESULT)
            sha = data.store_result(m[1], m[2], payload)
            return self.json(200, {"sha256": sha})
        if not self.browser_request():
            return
        return SIN_ATENDER

    def _post_sesion(self, path):
        """Sesión y usuarios."""
        if path == "/api/session":
            obj = self.json_body(2048)
            try:
                token, user = auth.login(obj.get("username"), obj.get("password"))
            except auth.AuthError as exc:
                return self.fail(401, str(exc))
            secure = config.COOKIE_SECURE
            return self.json(200, user, {"Set-Cookie": auth.cookie_header(token, secure)})
        if path == "/api/session/logout":
            user = self.current_user()
            auth.logout(self.session_token(), user["username"] if user else "-")
            return self.json(200, {"closed": True}, {"Set-Cookie": auth.clear_cookie_header()})
        if path == "/api/users":
            user = self.require("usuarios")
            if not user:
                return
            obj = self.json_body(4096)
            try:
                created = auth.create_user(user["username"], obj.get("username"),
                                           obj.get("display"), obj.get("role"), obj.get("password"))
            except auth.AuthError as exc:
                return self.fail(400, str(exc))
            return self.json(201, created)
        if m := PATH_USER.fullmatch(path):
            user = self.require("usuarios")
            if not user:
                return
            obj = self.json_body(4096)
            changes = {k: obj[k] for k in ("role", "active", "password") if k in obj}
            try:
                updated = auth.update_user(user["username"], m[1], changes)
            except auth.AuthError as exc:
                return self.fail(400, str(exc))
            return self.json(200, updated)
        return SIN_ATENDER

    def _post_ajustes(self, path):
        """Ajustes de SSO, DefectDojo e inteligencia."""
        if path == "/api/settings/sso":
            user = self.require("ajustes")
            if not user:
                return
            try:
                return self.json(200, oidc.save_config(user["username"], self.json_body(4096)))
            except ValueError as exc:
                return self.fail(400, str(exc))
        if path == "/api/settings/defectdojo":
            user = self.require("ajustes")
            if not user:
                return
            try:
                return self.json(200, defectdojo.save_config(user["username"], self.json_body(4096)))
            except ValueError as exc:
                return self.fail(400, str(exc))
        if path in ("/api/settings/defectdojo/token", "/api/settings/git-tokens"):
            # Tokens de solo escritura: van a un Secret de Kubernetes y no vuelven nunca en la respuesta.
            user = self.require("ajustes")
            if not user:
                return
            guardar = secretos.guardar_token_defectdojo if path.endswith("/token") else secretos.guardar_token_git
            try:
                return self.json(200, guardar(user["username"], self.json_body(4096)))
            except ValueError as exc:
                return self.fail(400, str(exc))
            except secretos.SinAcceso as exc:
                return self.fail(503, str(exc))
        if m := PATH_DOJO.fullmatch(path):
            user = self.require("aprobar")
            if not user:
                return
            try:
                return self.json(200, defectdojo.send(m[1], user["username"]))
            except ValueError as exc:
                return self.fail(409, str(exc))
        if path in ("/api/settings/inteligencia", "/api/settings/inteligencia/refresh"):
            user = self.require("ajustes")
            if not user:
                return
            if path.endswith("/refresh"):
                auth.audit(user["username"], "ajustes.inteligencia", "actualizar")
                return self.json(200, inteligencia.refresh_all(force=True))
            obj = self.json_body(1024)
            if not isinstance(obj.get("enabled"), bool):
                return self.fail(400, "Valor inválido")
            inteligencia.set_enabled(user["username"], obj["enabled"])
            return self.json(200, inteligencia.status())
        return SIN_ATENDER

    def _post_origen(self, path):
        """Proveedores Git, controles, programaciones e inspección de origen."""
        if path == "/api/v3/git-providers":
            user = self.require("ajustes")
            if not user:
                return
            from .web.git_source import set_providers
            result = set_providers(self.json_body(1024).get("providers"))
            auth.audit(user["username"], "ajustes.git", ", ".join(result["providers"]))
            return self.json(200, result)
        if path == "/api/v3/dashboard":
            if not self.require("leer"):
                return
            from .web.dashboard import dashboard
            return self.json(200, dashboard(self.json_body(1024*1024)))
        if m := re.fullmatch(r"/api/v3/controls/([a-z0-9-]+)/(test|command)", path):
            control, action = m.groups()
            user = self.require("evaluar" if action == "test" else "ajustes")
            if not user:
                return
            from .control_commands import parse, descriptor
            obj = self.json_body(8192)
            try:
                value = parse(control, obj.get("command"))
                if action == "test":
                    eid = data.create("demo", "normal", source_name="Prueba de control · "+control,
                                      checks=[control], trial=(control,value))
                    auth.audit(user["username"], "evaluacion.alta", eid, "prueba de comando "+control)
                    return self.json(201, {"id":eid})
                with data.connect() as con:
                    con.execute("BEGIN IMMEDIATE")
                    row = con.execute("SELECT value FROM control_commands WHERE control=?", (control,)).fetchone()
                    if obj.get("previous") != descriptor(control, row[0] if row else "")["command"]:
                        return self.fail(409, "El comando cambió. Recargá la biblioteca antes de guardar.")
                    con.execute("INSERT OR REPLACE INTO control_commands VALUES(?,?)", (control,value))
                    con.execute("INSERT INTO audit_log(at,actor,action,resource,detail) VALUES(?,?,?,?,?)",
                                (data.now(),user["username"],"control.comando",control,descriptor(control,value)["command"]))
                return self.json(200, descriptor(control,value))
            except ValueError as exc:
                return self.fail(400,str(exc))
        if path in ("/api/v3/schedules","/api/v3/schedule-pause","/api/v3/schedule-resume","/api/v3/schedule-delete","/api/v3/repeat"):
            user=self.require("evaluar")
            if not user:
                return
            from .web import schedules
            obj=self.json_body(16384)
            try:
                if path.endswith("/schedules"):
                    return self.json(200,{"id":schedules.save(obj,user["username"])})
                if path.endswith(("/schedule-resume", "/schedule-delete")):
                    action = path.rsplit("-", 1)[1]
                    schedules.change(action, obj, user["username"])
                    auth.audit(user["username"], "programacion." + action, obj["id"])
                    return self.json(200, {"ok": True})
                if path.endswith("/schedule-pause"):
                    with data.connect() as con:
                        changed=con.execute("UPDATE schedules SET state='paused',version=version+1 WHERE id=? AND owner=? AND version=?",
                                            (obj.get("id"),user["username"],obj.get("version"))).rowcount
                    if not changed:
                        raise ValueError("Recargá las programaciones.")
                    return self.json(200,{"paused":True})
                ev=data.get(str(obj.get("id","")))
                if ev and obj.get("policy") == "missing":
                    child = data.retry_missing(ev)
                    auth.audit(user["username"],"evaluacion.reintento",child,"Origen "+ev["id"])
                    return self.json(200,{"id":child})
                if not ev or obj.get("policy") not in ("branch","snapshot"):
                    raise ValueError("Evaluación o revisión inválida.")
                src=schedules.latest(ev["input_id"],obj.get("token","")) if obj["policy"]=="branch" else ev["input_id"]
                opts={"checks":ev["checks"]} if ev["checks"] else {"motors":ev["motors"]}
                eid=data.create(src,"normal",ev["repository_id"],source_name=ev["source_name"],branch=ev["branch"],**opts)
                auth.audit(user["username"],"evaluacion.alta",eid,"Repetición de "+ev["id"])
                return self.json(201,{"id":eid})
            except ValueError as exc:
                return self.fail(400,str(exc))
        if path == "/api/v3/controls":
            user = self.require("ajustes")
            if not user:
                return
            from .web.control_library import controls
            obj = self.json_body(4096)
            selected = obj.get("defaults",False)
            result = controls(selected, product=obj.get("product"))
            auth.audit(user["username"], "ajustes.controles", ",".join(selected))
            return self.json(200, {"controls":result})
        if path == "/api/v3/inspect-git":
            if not self.require("evaluar"):
                return
            from .web.git_source import inspect_git
            try:
                from .web.backlog import desired_functions
                with data.connect() as con:
                    desired=desired_functions(con)
                return self.json(201, inspect_git(self.json_body(8192),desired))
            except ValueError as exc:
                return self.fail(400, str(exc))
        if path == "/api/v3/inspect":
            if not self.require("evaluar"):
                return
            from .web import source
            from .web.backlog import desired_functions
            with data.connect() as con:
                desired=desired_functions(con)
            tmp = data.temp_input()
            try:
                self.read_body_to_file(data.MAX_ZIP, tmp)
                return self.json(201, source.inspect_file(tmp, self.headers.get("Content-Type", ""), desired))
            finally:
                tmp.unlink(missing_ok=True)
        return SIN_ATENDER

    def _post_catalogo(self, path):
        """Arquitecturas, catálogo y rama de producción."""
        if m := PATH_ARCH.fullmatch(path):
            user = self.require("arquitectura")
            if not user:
                return
            obj = self.json_body(256 * 1024)
            try:
                saved = architecture.save(m[1], obj.get("revision"), obj,
                                          can_validate="aprobar" in user["permissions"])
            except architecture.RevisionConflict as exc:
                return self.fail(409, str(exc))
            auth.audit(user["username"], "arquitectura.revision", m[1],
                       "revisión " + str(saved.get("revision")))
            return self.json(200, saved)
        if m := PATH_ARCH_RECONCILE.fullmatch(path):
            user = self.require("arquitectura")
            if not user:
                return
            obj = self.json_body(1024)
            eid, expected = str(obj.get("evaluation_id", "")), obj.get("revision")
            if expected is not None and (isinstance(expected, bool) or not isinstance(expected, int)):
                return self.fail(400, "Revisión esperada inválida")
            try:
                if obj.get("preview") is True:
                    return self.json(200, architecture.preview(m[1], eid))
                return self.json(200, architecture.reconcile(m[1], eid, user["username"], expected))
            except ValueError as exc:
                return self.fail(409, str(exc))
        if path == "/api/v3/production-branch":
            user = self.require("catalogo")
            if not user:
                return
            obj = self.json_body(4096)
            catalog.set_production_branch(obj.get("repo"),obj.get("branch"))
            auth.audit(user["username"],"rama.productiva",obj["repo"],obj["branch"])
            return self.json(200, {"saved":True})
        if path == "/api/catalog/collections":
            user = self.require("catalogo")
            if not user:
                return
            obj = self.json_body(65536)
            gid = catalog.import_portfolio(obj.get("name"),obj.get("component"),obj.get("repositories"))
            auth.audit(user["username"], "coleccion.importar", gid, "repositorios="+str(len(obj["repositories"])))
            return self.json(200, {"id":gid})
        if path == "/api/catalog":
            user = self.require("catalogo")
            if not user:
                return
            obj = self.json_body(4096)
            item = catalog.add(str(obj.get("kind", "")), obj.get("name"), obj.get("parent_id"))
            auth.audit(user["username"], "catalogo.alta", item["id"], item["kind"] + " " + item["name"])
            return self.json(201, {"node": item})
        return SIN_ATENDER

    def _post_plan(self, path):
        """Plan de análisis: tecnologías, variantes y lanzamiento."""
        if path == "/api/v3/pipeline-token":
            from .web import pipeline
            user = self.require("ajustes")
            if not user:
                return
            obj=self.json_body(4096)
            return self.json(200,pipeline.update_token(obj.get("repository"),obj.get("action"),user["username"]))
        if path == "/api/v3/revise-technologies":
            if not self.require("evaluar"):
                return
            from .web.source import revise
            return self.json(200, revise(self.json_body(16384)))
        if path == "/api/v3/variant-preview":
            if not self.require("leer"):
                return
            from .web import variants
            obj=self.json_body(2048)
            return self.json(200, {"command":variants.preview(obj)})
        if path in ("/api/v3/variants", "/api/v3/profiles", "/api/v3/launch"):
            from .web import variants
            user=self.require("evaluar" if path.endswith("/launch") else "ajustes")
            if not user:
                return
            obj=self.json_body(32768)
            if path.endswith("/launch"):
                key=variants.launch(obj)
            elif path.endswith("/profiles"):
                key=variants.save_profile(obj)
            else:
                key=variants.save_variant(obj,user["username"])
            auth.audit(user["username"],path.rsplit("/",1)[1],key)
            return self.json(201,{"id":key})
        return SIN_ATENDER

    def _post_evaluaciones(self, path):
        """Evaluaciones y cancelación."""
        if path == "/api/evaluations":
            user = self.require("evaluar")
            if not user:
                return
            obj = self.json_body(8192)
            repository_id = obj.get("repository_id")
            if repository_id is not None and not isinstance(repository_id, str):
                return self.fail(400, "Identificador de repositorio inválido")
            eid = data.create(str(obj.get("input_id", "")), str(obj.get("priority", "")),
                              repository_id=repository_id, source_name=obj.get("source_name", ""),
                              branch=obj.get("branch", ""), motors=obj.get("motors"), checks=obj.get("checks"))
            auth.audit(user["username"], "evaluacion.alta", eid,
                       "fuente=" + str(obj.get("input_id", "")) + " prioridad=" + str(obj.get("priority", "")))
            return self.json(201, {"id": eid, "state": "queued"})
        if m := PATH_CANCEL.fullmatch(path):
            user = self.require("evaluar")
            if not user:
                return
            if data.get(m[1]) is None:
                return self.fail(404, "Evaluación inexistente")
            changed = data.cancel(m[1])
            auth.audit(user["username"], "evaluacion.cancelacion", m[1],
                       "solicitada" if changed else "sin efecto")
            return self.json(200, {"requested": changed, "state": data.state(m[1])})
        return SIN_ATENDER

    def _post_administracion(self, path):
        """Alcance de usuarios y excepciones."""
        if m := re.fullmatch(r"/api/v3/users/([a-z][a-z0-9._-]{2,31})/scope", path):
            user = self.require("usuarios")
            if not user:
                return
            try:
                return self.json(200, {"scope": alcance.asignar(user["username"], m[1], self.json_body(8192).get("nodes"))})
            except alcance.AlcanceError as exc:
                return self.fail(400, str(exc))
        if path == "/api/v3/exceptions":
            user = self.require("proponer_excepcion")
            if not user:
                return
            obj = self.json_body(8192)
            try:
                huella = analisis.huella_de(obj.get("run"), obj.get("repository_id"), (obj.get("finding") or {}).get("id")) \
                    if isinstance(obj.get("run"), str) else None
                return self.json(201, excepciones.proponer(user["username"], obj.get("repository_id"),
                                                           obj.get("finding") or {}, obj.get("reason"), obj.get("expires"), huella))
            except excepciones.ExcepcionError as exc:
                return self.fail(409, str(exc))
        if path == "/api/v3/exceptions/caps":
            user = self.require("ajustes")
            if not user:
                return
            try:
                return self.json(200, {"caps": excepciones.definir_topes(user["username"], self.json_body(1024).get("caps"))})
            except excepciones.ExcepcionError as exc:
                return self.fail(400, str(exc))
        if m := re.fullmatch(r"/api/v3/exceptions/(exc-[a-f0-9]{20})/(approve|reject|revoke)", path):
            user = self.require("aprobar_excepcion")
            if not user:
                return
            accion = {"approve": excepciones.aprobar, "reject": excepciones.rechazar, "revoke": excepciones.revocar}[m[2]]
            try:
                return self.json(200, accion(user["username"], m[1], str(self.json_body(2048).get("note") or "")))
            except excepciones.ExcepcionError as exc:
                return self.fail(409, str(exc))
        return SIN_ATENDER

    def _post_informes(self, path):
        """Borradores y versiones de informe."""
        if m := PATH_DRAFT.fullmatch(path):
            user = self.require("borrador")
            if not user:
                return
            try:
                return self.json(201, approvals.create_draft(user["username"], m[1], m[2]))
            except approvals.ApprovalError as exc:
                return self.fail(409, str(exc))
        if m := PATH_VERSION_ACTION.fullmatch(path):
            needed = "borrador" if m[2] == "submit" else "aprobar"
            user = self.require(needed)
            if not user:
                return
            try:
                if m[2] == "submit":
                    return self.json(200, approvals.submit(user["username"], m[1]))
                if m[2] == "publish":
                    return self.json(200, approvals.publish(user["username"], m[1]))
                obj = self.json_body(8192)
                return self.json(200, approvals.review(user["username"], m[1],
                                                       str(obj.get("decision", "")),
                                                       obj.get("justification")))
            except approvals.ApprovalError as exc:
                return self.fail(409, str(exc))
        return SIN_ATENDER

    def log_message(self, fmt: str, *args: object) -> None:
        print("OMEGA HTTP:", fmt % args, flush=True)


def main() -> None:
    config.arrancar("core")
    data.initialize()
    auth.initialize()
    approvals.initialize()
    excepciones.initialize()
    alcance.initialize()
    inteligencia.initialize()
    defectdojo.initialize()
    oidc.initialize()
    import threading
    stop = threading.Event()
    from .web import pipeline, schedules
    pipeline.initialize()
    schedules.initialize()
    threading.Thread(target=schedules.background,args=(stop,),daemon=True,name="agenda").start()
    if config.INTELIGENCIA_FONDO:
        threading.Thread(target=inteligencia.background, args=(stop,), daemon=True, name="inteligencia").start()
    threading.Thread(target=defectdojo.background, args=(stop,), daemon=True, name="defectdojo").start()
    server = ThreadingHTTPServer(("0.0.0.0", config.PORT), Handler)
    print("OMEGA Core: acceso local con identidad y roles", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
