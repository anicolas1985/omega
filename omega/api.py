"""Core HTTP de OMEGA. Acceso solo por port-forward local; NO publicar en Internet.

Las rutas están declaradas en la tabla `RUTAS`, al final del módulo. Cada entrada dice qué acceso exige
(público, credencial interna de la evaluación, token de CI o sesión con un permiso) y el despacho lo
aplica antes de atender el pedido: ninguna protección depende del orden en que se declaran las rutas.
Todo POST, salvo el resultado interno de un motor, exige además la cabecera CSRF del navegador.
"""
from __future__ import annotations

import hmac
import json
import re
import secrets
import traceback
from dataclasses import dataclass
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, NamedTuple
from urllib.parse import parse_qs, urlsplit

from . import alcance, analisis, avisos, config, architecture, auth, boveda, catalog, data, defectdojo, engines, informes_guardados, inteligencia, oidc, reporting, secretos
from .errores import EntradaInvalida

HERE = Path(__file__).parent
MOTOR = "(" + "|".join(re.escape(m) for m in data.MOTORS) + ")"
EID = re.compile(r"^ev-[a-f0-9]{20}$")
NOVEDADES = Path(__file__).with_name("novedades.json")  # lo escribe CI al construir la imagen

PATH_EVAL = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})$")
PATH_CANCEL = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/cancel$")
PATH_EVAL_DELETE = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/delete$")
PATH_ART = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/artifacts/" + MOTOR + "$")
PATH_INTERNAL_ART = re.compile(r"^/internal/artifact/(ev-[a-f0-9]{20})/(cdxgen|semgrep)$")
PATH_INPUT = re.compile(r"^/internal/input/(ev-[a-f0-9]{20})$")
PATH_RESULT = re.compile(r"^/internal/result/(ev-[a-f0-9]{20})/" + MOTOR + "$")
PATH_EVAL_CURL_CAPTURA = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/curls/(cu-[a-f0-9]{20})/captura\.svg$")
PATH_INTERNAL_CURLS = re.compile(r"^/internal/curls/(ev-[a-f0-9]{20})$")
PATH_EVAL_CURLS = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/curls$")
PATH_GATE = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/gate$")
PATH_OPA = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/opa$")
PATH_NORMALIZED = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/normalized$")
PATH_RUNTIME = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/runtime-contract$")
PATH_ARCH = re.compile(r"^/api/architectures/(cat-[a-f0-9]{20})$")
PATH_ARCH_RECONCILE = re.compile(r"^/api/architectures/(cat-[a-f0-9]{20})/reconcile$")
PATH_REPO_ARCH = re.compile(r"^/api/v3/repositories/(cat-[a-f0-9]{20})/(architecture|diagrams)$")
PATH_REPORT = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/reports/(ejecutivo|tecnico|remediacion)$")
PATH_DRAFT = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/reports/(ejecutivo|tecnico|remediacion)/drafts$")
PATH_EVAL_VERSIONS = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/report-versions$")
PATH_VERSION = re.compile(r"^/api/reports/(inf-[a-f0-9]{20})$")
PATH_VERSION_DOC = re.compile(r"^/api/reports/(inf-[a-f0-9]{20})/(html|pdf)$")
PATH_VERSION_ACTION = re.compile(r"^/api/reports/(inf-[a-f0-9]{20})/(submit|review|publish)$")
PATH_AVISO = re.compile(r"^/api/avisos/(ev-[a-f0-9]{20})/visto$")
PATH_DOJO = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/defectdojo$")
PATH_DOJO_RESUMEN = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/defectdojo/resumen$")
PATH_DAST = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})/dast$")
PATH_USER = re.compile(r"^/api/users/([a-z][a-z0-9._-]{2,31})$")
PATH_USER_SCOPE = re.compile(r"^/api/v3/users/([a-z][a-z0-9._-]{2,31})/scope$")
PATH_CURLS = re.compile(r"^/api/objetos/(cat-[a-f0-9]{20})/curls$")
PATH_CURL = re.compile(r"^/api/objetos/(cat-[a-f0-9]{20})/curls/(cu-[a-f0-9]{20})$")
PATH_CURL_EJECUTAR = re.compile(r"^/api/objetos/(cat-[a-f0-9]{20})/curls/(cu-[a-f0-9]{20})/(ejecutar)$")
PATH_CURL_BORRAR = re.compile(r"^/api/objetos/(cat-[a-f0-9]{20})/curls/(cu-[a-f0-9]{20})/(borrar)$")
PATH_CURL_SISTEMA = re.compile(r"^/api/objetos/(cat-[a-f0-9]{20})/curls-sistema$")
PATH_CURL_PLANTILLA = re.compile(r"^/api/objetos/(cat-[a-f0-9]{20})/curls-plantilla$")
PATH_BOVEDA = re.compile(r"^/api/boveda/([a-z0-9][a-z0-9._-]{1,62})/(probar|borrar)$")
PATH_CONTROL_TEST = re.compile(r"^/api/v3/controls/([a-z0-9-]+)/(test)$")
PATH_CONTROL_COMMAND = re.compile(r"^/api/v3/controls/([a-z0-9-]+)/(command)$")
PATH_V2 = re.compile(r"^/v2/.*$")

# Archivos de la interfaz v3: ruta -> (archivo en omega/web, tipo).
ESTATICOS = {
    "/v3": ("home.html", "text/html"),
    "/v3/app.js": ("app.js", "text/javascript"),
    "/v3/style.css": ("style.css", "text/css"),
    "/v3/profiles.js": ("profiles.js", "text/javascript"),
    "/v3/pipeline.js": ("pipeline.js", "text/javascript"),
    "/v3/dast.js": ("dast.js", "text/javascript"),
    "/v3/arquitectura.js": ("arquitectura.js", "text/javascript"),
    "/v3/administracion.js": ("administracion.js", "text/javascript"),
    "/v3/reglas.js": ("reglas.js", "text/javascript"),
}

# Panel de la API con Swagger UI (solo administradores): ruta -> (archivo en omega/web, tipo).
SWAGGER = {
    "/v3/api": ("swagger.html", "text/html"),
    "/v3/swagger.js": ("swagger.js", "text/javascript"),
    "/v3/swagger.css": ("swagger.css", "text/css"),
    "/v3/vendor/swagger-ui/swagger-ui-bundle.js": ("vendor/swagger-ui/swagger-ui-bundle.js", "text/javascript"),
    "/v3/vendor/swagger-ui/swagger-ui.css": ("vendor/swagger-ui/swagger-ui.css", "text/css"),
}
# Solo recursos propios del Core. img-src admite data: por los íconos de Swagger UI; nada sale de OMEGA.
def marcar_desa(html: str) -> str:
    """Marca la interfaz como entorno de desarrollo: título, marca de la cabecera y clase CSS (colores en style.css)."""
    cambios = (
        ("<title>OMEGA · ", "<title>OMEGA DESA · "),
        ('<a aria-label="OMEGA" class="omega-brand"', '<a aria-label="OMEGA DESA" class="omega-brand"'),
        ("<span>OMEGA<small>", '<span>OMEGA <i class="entorno">DESA</i><small>'),
        ('<body id="omega">', '<body id="omega" class="entorno-desa">'),
    )
    for antes, despues in cambios:
        assert html.count(antes) == 1, "home.html cambió: no se encontró " + antes
        html = html.replace(antes, despues)
    return html


def version_activos() -> str:
    """Versión para el `?v=` de los archivos de la interfaz: solo caracteres seguros dentro de un atributo HTML."""
    return re.sub(r"[^A-Za-z0-9._-]", "", str(config.RELEASE or ""))[:64] or "dev"


def con_prefijo(valor):
    """Antepone OMEGA_PREFIJO a las rutas absolutas /api, /v3 y /salud de una URL o de un archivo estático.

    shortcut: reemplazo textual de literales "/api…" y "/v3…" en HTML, JS y CSS propios; si un archivo arma
    rutas de otra forma, hay que sumarlo acá.
    """
    if not config.PREFIJO:
        return valor
    if isinstance(valor, str):
        return config.PREFIJO + valor if re.match(r"/(api|v3|salud)\b|/$", valor) else valor
    return re.sub(rb"""(["'`(])/(api|v3|salud)\b""", lambda m: m[1] + config.PREFIJO.encode() + b"/" + m[2], valor)


CSP_SWAGGER = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
               "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

# Cabeceras de endurecimiento. Los archivos descargados no se renderizan: CSP sin ningún origen.
PERMISSIONS_POLICY = "accelerometer=(), camera=(), geolocation=(), gyroscope=(), microphone=(), payment=(), usb=()"
CSP_ARCHIVO = "default-src 'none'; frame-ancestors 'none'; sandbox"

# Accesos que no son un permiso de rol.
PUBLICO = "publico"
INTERNO = "interno"          # Job de transferencia con la credencial de su evaluación; sin CSRF.
CI_O_LEER = "ci_o_leer"      # Token de CI del repositorio, o sesión con permiso «leer».


@dataclass(frozen=True)
class Ruta:
    metodo: str
    patron: str | re.Pattern
    acceso: str               # PUBLICO, INTERNO, CI_O_LEER o el permiso que exige la sesión
    atender: Callable
    resumen: str = ""         # Para la especificación OpenAPI; obligatorio en /api/ e /internal/.
    consulta: tuple[str, ...] = ()  # Parámetros de la URL que lee el handler.


class Pedido(NamedTuple):
    usuario: dict | None
    m: re.Match | None
    query: dict
    ruta: str
    alcance_ci: str | None = None


def lote_offline(archivo=Path("/run/omega-lote/fecha"), ahora=None):
    """Solo la fecha informada por el operador. El Core no monta el volumen de bases."""
    try:
        with archivo.open("rb") as handle:
            valor = handle.read(21).decode("ascii")
        if len(valor) != 20:
            return None
        fecha = datetime.strptime(valor, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (OSError, ValueError):
        return None
    minutos = ((ahora or datetime.now(timezone.utc)) - fecha).total_seconds() // 60
    return {"fecha": valor, "edad_minutos": int(minutos)} if minutos >= 0 else None


def lote_vigente():
    """La fecha más reciente entre la que informó el operador y la del último lote activado desde Ajustes."""
    from . import bases
    desde_omega = bases.estado()["fecha_lote"]
    operador = lote_offline()
    if desde_omega and (not operador or desde_omega > operador["fecha"]):
        fecha = datetime.strptime(desde_omega, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return {"fecha": desde_omega, "edad_minutos": int((datetime.now(timezone.utc) - fecha).total_seconds() // 60)}
    return operador


class Handler(BaseHTTPRequestHandler):
    server_version = "OMEGA"
    sys_version = ""
    # Tiempo máximo sin actividad por lectura o escritura en el socket (no por pedido completo): un cliente
    # colgado libera el hilo y una subida de ZIP que sigue enviando bytes no se corta.
    timeout = config.SOCKET_TIMEOUT or 60

    def reply(self, code: int, content: bytes, kind: str = "application/json; charset=utf-8",
              headers: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", kind)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self._cabeceras_seguras()
        if "Content-Security-Policy" not in (headers or {}):
            self.send_header("Content-Security-Policy",
                         f"default-src 'none'; style-src 'self' 'sha256-{reporting.REPORT_STYLE_HASH}'; script-src 'self' 'sha256-{reporting.FILTER_HASH}'; "
                         "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(content)

    def _cabeceras_seguras(self) -> None:
        """Cabeceras de endurecimiento comunes a toda respuesta, sea en memoria o un archivo."""
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", PERMISSIONS_POLICY)
        if config.COOKIE_SECURE or config.PROFILE == "production":
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    def json(self, code: int, obj: dict | list, headers: dict | None = None) -> None:
        self.reply(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), headers=headers)

    def session_token(self) -> str | None:
        return auth.token_from_cookie(self.headers.get("Cookie"), config.COOKIE_SECURE)

    def client_ip(self) -> str:
        """IP del cliente: la del socket, o la de X-Forwarded-For solo si viene de un proxy configurado."""
        return auth.ip_del_cliente(self.client_address[0] if self.client_address else "",
                                   self.headers.get("X-Forwarded-For"), config.PROXIES_CONFIABLES)

    def current_user(self) -> dict | None:
        if not hasattr(self, "_user"):
            self._user = auth.resolve(self.session_token())
        return self._user

    def require(self, permission: str, camino: str) -> dict | None:
        """Devuelve el usuario si tiene el permiso; si no, responde 401/403.

        `camino` es la ruta ya sin el prefijo de OMEGA_PREFIJO, la misma con la que se eligió el handler: el alcance
        del lector se juzga sobre ella y no sobre `self.path`, que todavía lleva el prefijo."""
        user = self.current_user()
        if user is None:
            self.denegar(HTTPStatus.UNAUTHORIZED, "Sesión requerida", "sin_sesion")
            return None
        if user.get("must_change_password"):
            self.denegar(HTTPStatus.FORBIDDEN, "Tenés que cambiar tu contraseña antes de continuar",
                         "cambio_de_clave_pendiente", user.get("username"))
            return None
        if permission not in user["permissions"]:
            self.denegar(HTTPStatus.FORBIDDEN, "Tu rol no permite esta acción", "rol_sin_permiso", user.get("username"))
            return None
        if not alcance.permite(user, camino):
            self.denegar(HTTPStatus.FORBIDDEN, "Tu alcance de productos y colecciones no incluye este recurso",
                         "fuera_de_alcance", user.get("username"))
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
            raise EntradaInvalida("Se espera JSON en la solicitud")
        obj = json.loads(self.read_body(limit))
        if not isinstance(obj, dict):
            raise EntradaInvalida("Formato de solicitud inválido")
        return obj

    def denegar(self, status: int, message: str, motivo: str, usuario: str | None = None) -> None:
        """Responde 401/403 y deja un evento de seguridad (sin cuerpos, cookies ni tokens)."""
        auth.evento_seguridad("acceso.denegado", motivo=motivo, estado=int(status), usuario=usuario or "-",
                              ip=self.client_ip(), metodo=self.command, ruta=urlsplit(self.path).path)
        self.fail(status, message)

    def fail(self, status: int, message: str) -> None:
        self.json(status, {"error": message})

    def _body_size(self, limit: int) -> int:
        try:
            size = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            raise EntradaInvalida("Content-Length inválido")
        if size > limit:
            raise EntradaInvalida(f"El contenido pesa {self._tamano_legible(size)} y supera el máximo de "
                                  f"{self._tamano_legible(limit)} que acepta OMEGA en esta operación")
        if size < 0:
            raise EntradaInvalida("Tamaño de solicitud inválido")
        return size

    @staticmethod
    def _tamano_legible(n: int) -> str:
        return f"{n / 1048576:g} MiB" if n >= 1048576 else f"{max(n, 0) / 1024:g} KiB"

    def read_body(self, limit: int) -> bytes:
        size = self._body_size(limit)
        body = self.rfile.read(size)
        if len(body) != size:
            raise EntradaInvalida("Contenido incompleto")
        return body

    def read_body_to_file(self, limit: int, dest: Path) -> None:
        """Escribe el cuerpo en disco por partes; no ocupa memoria del tamaño del ZIP."""
        remaining = self._body_size(limit)
        with dest.open("xb") as f:
            while remaining:
                chunk = self.rfile.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise EntradaInvalida("Contenido incompleto")
                f.write(chunk)
                remaining -= len(chunk)

    def reply_file(self, code: int, path: Path, kind: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(path.stat().st_size))
        self.send_header("Cache-Control", "no-store")
        self._cabeceras_seguras()
        self.send_header("Content-Security-Policy", CSP_ARCHIVO)
        self.end_headers()
        with path.open("rb") as f:
            while chunk := f.read(1024 * 1024):
                self.wfile.write(chunk)

    def authorized(self, eid: str) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or not data.authenticated(eid, auth[7:]):
            self.denegar(HTTPStatus.FORBIDDEN, "Autorización interna inválida", "credencial_interna_invalida")
            return False
        return True

    def browser_request(self) -> bool:
        # Cabecera no enviable por formularios cross-site; sin CORS.
        if self.headers.get("X-OMEGA-CSRF") != "1":
            self.denegar(HTTPStatus.FORBIDDEN, "Solicitud de navegador no autorizada", "csrf")
            return False
        origin = self.headers.get("Origin")
        host = self.headers.get("Host")
        if origin and host and origin not in ("http://" + host, "https://" + host):
            self.denegar(HTTPStatus.FORBIDDEN, "Origen no autorizado", "origen")
            return False
        return True

    # ---------------------------------------------------------------- despacho

    def do_GET(self) -> None:
        self._atender("GET")

    def do_POST(self) -> None:
        self._atender("POST")

    def do_PATCH(self) -> None:
        self._atender("PATCH")

    def send_response(self, code: int, message: str | None = None) -> None:
        self._enviado = True
        super().send_response(code, message)

    def _atender(self, metodo: str) -> None:
        """Despacha el pedido y garantiza una respuesta aunque algo falle.

        Entrada inválida con mensaje de OMEGA: 400 con ese mensaje. Otro ValueError o TypeError: 400
        genérico (el mensaje puede venir de la biblioteca estándar y no se muestra). Cualquier otro error:
        500 con una referencia que también queda en el log, sin detalles internos en la respuesta.
        """
        self._enviado = False
        try:
            self._despachar(metodo)
        except (BrokenPipeError, ConnectionResetError):
            return  # El cliente cortó: no hay a quién responder.
        except TimeoutError:
            self.close_connection = True  # Cliente colgado: se libera el hilo sin responder.
            auth.evento_seguridad("socket.timeout", ip=self.client_ip(), metodo=metodo)
            return
        except EntradaInvalida as exc:
            self._responder_error(400, str(exc) or "Datos inválidos")
        except (ValueError, TypeError) as exc:
            # Puede ser un dato mal formado o un error de programación: queda en el log para distinguirlos.
            self._registrar("400 genérico", metodo, exc)
            self._responder_error(400, "Datos inválidos")
        except Exception as exc:  # noqa: BLE001 - última barrera: nunca cortar sin respuesta
            ref = self._registrar("error interno", metodo, exc)
            self._responder_error(500, f"Error interno de OMEGA. Referencia: {ref}")

    def _registrar(self, tipo: str, metodo: str, exc: Exception) -> str:
        ref = secrets.token_hex(4)
        marcos = " <- ".join(f"{Path(f.filename).name}:{f.lineno} {f.name}"
                             for f in reversed(traceback.extract_tb(exc.__traceback__)[-4:]))
        # Sin el mensaje de la excepción ni la consulta de la URL: pueden traer datos sensibles.
        print(f"OMEGA HTTP: {tipo} ref={ref} {metodo} {urlsplit(self.path).path} "
              f"{type(exc).__name__} en {marcos}", flush=True)
        return ref

    def _responder_error(self, codigo: int, mensaje: str) -> None:
        if self._enviado:
            return  # La respuesta ya empezó: no se puede cambiar el código.
        try:
            self.fail(codigo, mensaje)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _despachar(self, metodo: str) -> None:
        partes = urlsplit(self.path)
        if config.PREFIJO and (partes.path == config.PREFIJO or partes.path.startswith(config.PREFIJO + "/")):
            partes = partes._replace(path=partes.path[len(config.PREFIJO):] or "/v3")
        ruta, m = buscar(metodo, partes.path)
        if metodo in ("POST", "PATCH") and (ruta is None or ruta.acceso != INTERNO) and not self.browser_request():
            return
        if ruta is None:
            # En GET, quien no tiene sesión recibe 401 y no puede distinguir qué rutas existen.
            if metodo == "GET" and not self.require("leer", partes.path):
                return
            return self.fail(404, "Ruta inexistente")
        usuario = alcance_ci = None
        if ruta.acceso == INTERNO:
            if not self.authorized(m[1]):
                return
        elif ruta.acceso == CI_O_LEER:
            cabecera = self.headers.get("Authorization", "")
            if cabecera:
                from .web import pipeline
                alcance_ci = pipeline.token_scope(cabecera)
                if not alcance_ci:
                    return self.denegar(401, "Token de CI inválido", "token_ci_invalido")
            elif not (usuario := self.require("leer", partes.path)):
                return
        elif ruta.acceso != PUBLICO:
            if not (usuario := self.require(ruta.acceso, partes.path)):
                return
        query = parse_qs(partes.query) if metodo == "GET" else {}
        return ruta.atender(self, Pedido(usuario, m, query, partes.path, alcance_ci))

    def _redirigir(self, destino: str, cookies: tuple[str, ...] = ()) -> None:
        self.send_response(302)
        self.send_header("Location", con_prefijo(destino))
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        if cookies:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()

    # ---------------------------------------------------------------- públicas

    def _salud(self, p: Pedido):
        return self.json(200, {"status": "ok", "component": "omega-core", "release": config.RELEASE})

    def _version(self, p: Pedido):
        from .revision_gitops import revision
        return self.json(200, {"product": "OMEGA", "major": 3,
                               "release": config.RELEASE, "entorno": config.ENTORNO,
                               "gitops": revision(),
                               "ui": "security-workspace-v2",
                               "engines": engines.enabled_names(),
                               "trivy_snapshot": ((engines.manifest().get("trivy") or {}).get("created"))})

    def _a_v3(self, p: Pedido):
        # «/» y la interfaz v2 retirada llegan a v3.
        return self._redirigir("/v3")

    def _estatico(self, p: Pedido):
        name, mime = ESTATICOS[p.ruta]
        contenido = (HERE / "web" / name).read_bytes()
        if p.ruta == "/v3":
            # Cache-busting: cada versión desplegada pide sus propios app.js, administracion.js y style.css.
            contenido = contenido.replace(b"@@RELEASE@@", version_activos().encode())
            if config.ENTORNO == "desa":
                contenido = marcar_desa(contenido.decode("utf-8")).encode("utf-8")
        return self.reply(200, con_prefijo(contenido), mime + "; charset=utf-8")

    def _swagger(self, p: Pedido):
        name, mime = SWAGGER[p.ruta]
        return self.reply(200, con_prefijo((HERE / "web" / name).read_bytes()), mime + "; charset=utf-8",
                          {"Content-Security-Policy": CSP_SWAGGER})

    def _diagramas_css(self, p: Pedido):
        from .web import report
        return self.reply(200, report.DIAGRAMAS_CSS.encode(), "text/css; charset=utf-8")

    # ---------------------------------------------------------------- internas (Jobs de transferencia)

    def _interna_entrada(self, p: Pedido):
        src = data.input_source(p.m[1])
        if isinstance(src, bytes):
            return self.reply(200, src, "application/zip")
        return self.reply_file(200, src, "application/zip")

    def _interna_artefacto(self, p: Pedido):
        # Solo los artefactos que otros motores necesitan: SBOM (cdxgen) y SARIF (semgrep), de la misma evaluación.
        try:
            raw = data.artifact_bytes(p.m[1], p.m[2])
        except ValueError:
            return self.fail(409, "SBOM requerido no disponible")
        return self.reply(200, raw)

    def _interna_resultado(self, p: Pedido):
        payload = self.read_body(data.MAX_RESULT)
        sha = data.store_result(p.m[1], p.m[2], payload)
        return self.json(200, {"sha256": sha})

    def _interna_curls(self, p: Pedido):
        """El Worker pide ejecutar las pruebas curl de la evaluación. Solo corre en el Core: la bóveda no sale de acá."""
        from .curls import evaluacion
        eid = p.m[1]
        if data.state(eid) != "running":
            return self.fail(409, "La evaluación no está en ejecución")
        try:
            resumen = evaluacion.ejecutar_evaluacion(eid)
        except RuntimeError as exc:
            return self.fail(409, str(exc))
        if resumen["pruebas"]:
            auth.audit("worker", "curls.evaluacion", eid, " ".join(f"{k}={v}" for k, v in resumen.items()))
        return self.json(200, resumen)

    def _evaluacion_curls(self, p: Pedido):
        from .curls import evaluacion
        if not data.get(p.m[1]):
            return self.fail(404, "Evaluación no encontrada")
        return self.json(200, {"resultados": evaluacion.resultados(p.m[1])})

    def _evaluacion_curl_captura(self, p: Pedido):
        """Captura SVG de una prueba. Sale ya tapada y verificada contra la lista blanca de etiquetas; con CSP_ARCHIVO
        (sandbox, sin scripts) y nosniff, aun abierta directo en el navegador no ejecuta nada."""
        from .curls import evaluacion
        if not data.get(p.m[1]):
            return self.fail(404, "Evaluación no encontrada")
        svg = evaluacion.captura_de(p.m[1], p.m[2])
        if svg is None:
            return self.fail(404, "La prueba no tiene captura en esta evaluación")
        return self.reply(200, svg.encode("utf-8"), "image/svg+xml; charset=utf-8",
                          {"Content-Security-Policy": CSP_ARCHIVO,
                           "Content-Disposition": f'attachment; filename="curl-{p.m[2]}.svg"'})

    # ---------------------------------------------------------------- sesión y SSO

    def _sesion_actual(self, p: Pedido):
        user = self.current_user()
        return self.json(200, user) if user else self.fail(401, "Sesión requerida")

    def _sesion_ingresar(self, p: Pedido):
        obj = self.json_body(2048)
        try:
            token, user = auth.login(obj.get("username"), obj.get("password"), self.client_ip(), obj.get("code"))
        except auth.MfaRequerida as exc:
            return self.json(401, {"error": str(exc), "mfa_required": True})
        except auth.AuthError as exc:
            return self.fail(401, str(exc))
        return self.json(200, user, {"Set-Cookie": auth.cookie_header(token, config.COOKIE_SECURE)})

    def _sesion_salir(self, p: Pedido):
        user = self.current_user()
        auth.logout(self.session_token(), user["username"] if user else "-")
        # ASVS 5.0 V14.3.1: el navegador borra caché y almacenamiento del origen al cerrar la sesión.
        return self.json(200, {"closed": True}, {"Set-Cookie": auth.clear_cookie_header(config.COOKIE_SECURE),
                                                 "Clear-Site-Data": '"cache", "storage"'})

    def _sesion_propia(self) -> dict | None:
        """Usuario de la sesión para las acciones sobre la propia cuenta, sin permiso de rol ni alcance."""
        user = self.current_user()
        if user is None:
            self.fail(HTTPStatus.UNAUTHORIZED, "Sesión requerida")
        return user

    def _sin_cambio_pendiente(self, user: dict) -> bool:
        """Responde 403 y devuelve True si el usuario todavía debe cambiar su contraseña."""
        if user.get("must_change_password"):
            self.fail(HTTPStatus.FORBIDDEN, "Tenés que cambiar tu contraseña antes de continuar")
            return True
        return False

    def _clave_propia(self, p: Pedido):
        if not (user := self._sesion_propia()):
            return
        obj = self.json_body(4096)
        try:
            auth.cambiar_clave(user["username"], obj.get("current_password"), obj.get("new_password"),
                               self.session_token(), self.client_ip())
        except auth.AuthError as exc:
            return self.fail(400, str(exc))
        return self.json(200, auth.resolve(self.session_token()))

    def _mfa_iniciar(self, p: Pedido):
        if not (user := self._sesion_propia()) or self._sin_cambio_pendiente(user):
            return
        try:
            return self.json(200, auth.iniciar_mfa(user["username"]))
        except auth.AuthError as exc:
            return self.fail(400, str(exc))

    def _mfa_activar(self, p: Pedido):
        if not (user := self._sesion_propia()) or self._sin_cambio_pendiente(user):
            return
        try:
            codigos = auth.confirmar_mfa(user["username"], self.json_body(1024).get("code"))
        except auth.AuthError as exc:
            return self.fail(400, str(exc))
        return self.json(200, {"enabled": True, "recovery_codes": codigos})

    def _mfa_desactivar(self, p: Pedido):
        if not (user := self._sesion_propia()) or self._sin_cambio_pendiente(user):
            return
        obj = self.json_body(1024)
        try:
            auth.desactivar_mfa(user["username"], obj.get("password"), obj.get("code"),
                              self.client_ip())
        except auth.AuthError as exc:
            return self.fail(400, str(exc))
        return self.json(200, {"enabled": False})

    def _oidc_estado(self, p: Pedido):
        return self.json(200, oidc.public_status())

    def _oidc_ingreso(self, p: Pedido):
        try:
            target = oidc.authorize_url()
        except oidc.OidcError as exc:
            return self.sso_page(str(exc))
        state = parse_qs(urlsplit(target).query)["state"][0]
        secure = "; Secure" if self._estado_oidc() != "omega_oidc_state" else ""
        return self._redirigir(target, (f"{self._estado_oidc()}={state}; Path={con_prefijo('/api/oidc/callback')}; HttpOnly; "
                                        f"SameSite=Lax; Max-Age=600{secure}",))

    @staticmethod
    def _estado_oidc() -> str:
        """Cookie del state: con HTTPS lleva el prefijo __Secure- (ASVS 5.0 V3.3.1; __Host- exigiría Path=/)."""
        https = urlsplit(oidc.config()["redirect_base"]).scheme == "https"
        return "__Secure-omega_oidc_state" if https else "omega_oidc_state"

    def _oidc_regreso(self, p: Pedido):
        query = p.query
        state = (query.get("state") or [""])[0]
        cookies = [part.strip().partition("=")[2] for part in self.headers.get("Cookie", "").split(";")
                   if part.strip().partition("=")[0] == self._estado_oidc()]
        if len(cookies) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]{32}", state) or not hmac.compare_digest(cookies[0].encode(), state.encode()):
            return self.sso_page("La solicitud de ingreso no corresponde a esta sesión")
        if "error" in query:
            return self.sso_page("Entra ID rechazó el ingreso: " + (query.get("error") or [""])[0][:80])
        try:
            token, _user = oidc.complete(state, (query.get("code") or [""])[0])
        except (oidc.OidcError, OSError, ValueError) as exc:
            message = str(exc) if isinstance(exc, oidc.OidcError) else "No se pudo completar el ingreso con Entra ID"
            return self.sso_page(message)
        return self._redirigir("/v3", (f"{self._estado_oidc()}=; Path={con_prefijo('/api/oidc/callback')}; HttpOnly; SameSite=Lax; Max-Age=0"
                                       + ("; Secure" if self._estado_oidc() != "omega_oidc_state" else ""),
                                       auth.cookie_header(token, config.COOKIE_SECURE)))

    # ---------------------------------------------------------------- usuarios, ajustes y auditoría

    def _usuarios_listar(self, p: Pedido):
        return self.json(200, {"users": auth.users(), "roles": list(auth.ROLES)})

    def _usuario_alta(self, p: Pedido):
        obj = self.json_body(4096)
        try:
            created = auth.create_user(p.usuario["username"], obj.get("username"),
                                       obj.get("display"), obj.get("role"), obj.get("password"))
        except auth.AuthError as exc:
            return self.fail(400, str(exc))
        return self.json(201, created)

    def _usuario_cambio(self, p: Pedido):
        obj = self.json_body(4096)
        changes = {k: obj[k] for k in ("role", "active", "password", "mfa") if k in obj}
        try:
            updated = auth.update_user(p.usuario["username"], p.m[1], changes)
        except auth.AuthError as exc:
            return self.fail(400, str(exc))
        return self.json(200, updated)

    def _alcance_asignar(self, p: Pedido):
        try:
            return self.json(200, {"scope": alcance.asignar(p.usuario["username"], p.m[1],
                                                            self.json_body(8192).get("nodes"))})
        except alcance.AlcanceError as exc:
            return self.fail(400, str(exc))

    def _openapi(self, p: Pedido):
        from . import openapi
        return self.json(200, openapi.especificacion())

    def _auditoria_ver(self, p: Pedido):
        return self.json(200, {"events": auth.audit_events(), "env": "omega-" + config.ENTORNO})

    def _sso_ver(self, p: Pedido):
        return self.json(200, oidc.config())

    def _sso_guardar(self, p: Pedido):
        try:
            return self.json(200, oidc.save_config(p.usuario["username"], self.json_body(4096)))
        except ValueError as exc:
            return self.fail(400, str(exc))

    def _dojo_ajustes_ver(self, p: Pedido):
        return self.json(200, defectdojo.config())

    def _dojo_ajustes_guardar(self, p: Pedido):
        try:
            return self.json(200, defectdojo.save_config(p.usuario["username"], self.json_body(4096)))
        except ValueError as exc:
            return self.fail(400, str(exc))

    def _token_guardar(self, p: Pedido):
        # Tokens de solo escritura: van a un Secret de Kubernetes y no vuelven nunca en la respuesta.
        try:
            return self.json(200, secretos.guardar_token_defectdojo(p.usuario["username"], self.json_body(4096)))
        except ValueError as exc:
            return self.fail(400, str(exc))
        except secretos.SinAcceso as exc:
            return self.fail(503, str(exc))

    def _boveda_listar(self, p: Pedido):
        # Metadatos de la bóveda, nunca valores (zero-read). Con source_type, solo los compatibles.
        try:
            return self.json(200, {"env": boveda.entorno(), "secretos": boveda.listar(p.query.get("source_type", [""])[0] or None)})
        except boveda.SinBoveda as exc:
            return self.fail(503, str(exc))

    def _boveda_definir(self, p: Pedido):
        try:
            return self.json(200, boveda.definir(p.usuario["username"], self.json_body(32 * 1024)))
        except boveda.SinBoveda as exc:
            return self.fail(503, str(exc))

    def _boveda_accion(self, p: Pedido):
        alias, accion = p.m[1], p.m[2]
        try:
            if accion == "probar":
                return self.json(200, boveda.probar(p.usuario["username"], alias, self.json_body(4096)))
            return self.json(200, boveda.borrar(p.usuario["username"], alias, self.json_body(1024).get("confirm")))
        except KeyError:
            return self.fail(404, "Alias inexistente")
        except boveda.SinBoveda as exc:
            return self.fail(503, str(exc))

    def _dojo_envios(self, p: Pedido):
        if data.get(p.m[1]) is None:
            return self.fail(404, "Evaluación inexistente")
        return self.json(200, {"sends": defectdojo.history(p.m[1]), "faltantes": defectdojo.faltantes_de(p.m[1])})

    def _dojo_resumen(self, p: Pedido):
        try:
            return self.json(200, defectdojo.resumen(p.m[1]))
        except ValueError as exc:
            return self.fail(409, str(exc))

    def _dast_ver(self, p: Pedido):
        if data.get(p.m[1]) is None:
            return self.fail(404, "Evaluación inexistente")
        from . import validaciones_dinamicas
        return self.json(200, validaciones_dinamicas.listar(p.m[1]))

    def _dast_guardar(self, p: Pedido):
        if data.get(p.m[1]) is None:
            return self.fail(404, "Evaluación inexistente")
        from . import validaciones_dinamicas
        return self.json(200, validaciones_dinamicas.guardar(
            p.m[1], self.json_body(2_000_000), actor=p.usuario["username"]))

    def _dojo_enviar(self, p: Pedido):
        try:
            return self.json(200, defectdojo.send(p.m[1], p.usuario["username"]))
        except ValueError as exc:
            return self.fail(409, str(exc))

    def _almacenamiento_ver(self, p: Pedido):
        return self.json(200, {**data.storage_report(), "lote_offline": lote_vigente()})

    def _almacenamiento_guardar(self, p: Pedido):
        actor = p.usuario["username"]
        obj = self.json_body(1024)
        if p.ruta.endswith("/limpiar"):
            # Sin "ejecutar": true solo devuelve lo que se liberaría.
            if obj.get("ejecutar") is not True:
                return self.json(200, {"ejecutado": False, "borrados": 0, "reporte": data.storage_report()})
            borrados = data.prune_inputs()
            auth.audit(actor, "ajustes.almacenamiento", f"limpieza borrados={borrados}")
            return self.json(200, {"ejecutado": True, "borrados": borrados, "reporte": data.storage_report()})
        try:
            data.set_retention_days(obj.get("dias"), actor)
        except EntradaInvalida as exc:
            return self.fail(400, str(exc))
        return self.json(200, data.storage_report())

    def _inteligencia_ver(self, p: Pedido):
        return self.json(200, inteligencia.status())

    def _inteligencia_guardar(self, p: Pedido):
        actor = p.usuario["username"]
        if p.ruta.endswith("/refresh"):
            auth.audit(actor, "ajustes.inteligencia", "actualizar")
            return self.json(200, inteligencia.refresh_all(force=True))
        obj = self.json_body(1024)
        if not isinstance(obj.get("enabled"), bool):
            return self.fail(400, "Valor inválido")
        inteligencia.set_enabled(actor, obj["enabled"])
        return self.json(200, inteligencia.status())

    def _bases_ver(self, p: Pedido):
        from . import bases
        return self.json(200, {**bases.estado(), "lote_offline": lote_vigente(), "ejecutor": config.EJECUTOR})

    def _bases_actualizar(self, p: Pedido):
        from . import bases
        obj = self.json_body(256)
        if config.EJECUTOR != "kubernetes":
            return self.fail(409, "La actualización con un click necesita el ejecutor de Kubernetes")
        pedido = bases.pedir(obj.get("motor"), p.usuario["username"])
        auth.audit(p.usuario["username"], "ajustes.bases", "actualizar " + pedido["motor"])
        return self.json(202, pedido)

    def _proveedores_ver(self, p: Pedido):
        from .web.git_source import PROVIDERS, allowed_providers
        return self.json(200, {"providers": allowed_providers(), "hosts": PROVIDERS})

    def _proveedores_guardar(self, p: Pedido):
        from .web.git_source import set_providers
        result = set_providers(self.json_body(1024).get("providers"))
        auth.audit(p.usuario["username"], "ajustes.git", ", ".join(result["providers"]))
        return self.json(200, result)

    # ---------------------------------------------------------------- compuerta y pipeline

    def _compuerta(self, p: Pedido):
        from .web import pipeline
        evaluation = data.get(p.m[1])
        if not evaluation or (p.alcance_ci and evaluation["repository_id"] != p.alcance_ci):
            return self.fail(404, "Evaluación inexistente")
        return self.json(200, pipeline.result(p.m[1]))

    def _gate_opa(self, p: Pedido):
        from . import gate
        umbral = (p.query.get("fail_on") or ["alta"])[0]
        if umbral not in ("critica", "alta", "media", "baja"):
            return self.fail(400, "Umbral inválido")
        report = analisis.analyze(p.m[1])
        if not report:
            return self.fail(404, "Evaluación no encontrada")
        return self.json(200, {"evaluation_id": p.m[1], "fail_on": umbral, **gate.decision(report, p.m[1], umbral)})

    def _opa_simular(self, p: Pedido):
        # Simulador anti-SSRF de la consola: evalúa la política de un paso curl sin enviarlo.
        from . import gate
        from .curls import almacen, variables
        obj = self.json_body(16384)
        url, cabeceras, tiempo = obj.get("url"), obj.get("headers") or [], obj.get("timeout_s", 10)
        if (not isinstance(url, str) or len(url) > 2048 or not isinstance(cabeceras, list)
                or not all(isinstance(c, dict) and isinstance(c.get("name"), str) and isinstance(c.get("value", ""), str)
                           for c in cabeceras) or type(tiempo) not in (int, float)):
            return self.fail(400, "Pedido de simulación inválido")
        entrada = variables.entrada_gate({"url": url, "tiempo_maximo_s": tiempo,
                                          "cabeceras": [(c["name"], c.get("value", "")) for c in cabeceras[:50]]},
                                         almacen.hosts_globales())
        try:
            motivos = gate.evaluar(entrada)
        except gate.ErrorGate as exc:
            return self.json(200, {"input": entrada, "exit_code": gate.ERROR_TECNICO, "deny": [str(exc)]})
        return self.json(200, {"input": entrada, "exit_code": gate.codigo(motivos), "deny": motivos})

    def _imagenes(self, p: Pedido):
        # Lo escribe CI (ops/omega/verificar_firmas.py --propias --json) al construir la imagen del Core.
        archivo = Path(__file__).with_name("firmas_estado.json")
        firmas = json.loads(archivo.read_text()) if archivo.is_file() else {}
        estados = firmas.get("imagenes", {})
        return self.json(200, {"entorno": config.ENTORNO, "release": config.RELEASE,
                               "cosign_verificado_en": firmas.get("verificado_en"),
                               "images": [{"motor": m, "image": i,
                                           "cosign": estados.get(i.rsplit("@", 1)[-1], "sin_verificar")}
                                          for m, i in sorted(engines.enabled_images().items())]})

    def _novedades(self, p: Pedido):
        # Lo escribe CI (ops/omega/generar_novedades.py) al construir la imagen; sin el archivo la consola lo avisa.
        try:
            datos = json.loads(NOVEDADES.read_text(encoding="utf-8"))
            if not isinstance(datos, dict) or not isinstance(datos.get("cambios", []), list):
                raise ValueError("forma inesperada")
        except (OSError, ValueError):
            return self.json(200, {"disponible": False, "release": config.RELEASE, "entorno": config.ENTORNO, "cambios": []})
        return self.json(200, {"disponible": True, "release": config.RELEASE, "entorno": config.ENTORNO,
                               "commit": datos.get("commit"), "generado": datos.get("generado"),
                               "cambios": datos.get("cambios", [])})

    def _promocion_ver(self, p: Pedido):
        from . import promocion
        base = {"configurada": promocion.configurada(), "repo": config.PROMOCION_REPO,
                "desde": promocion.DESDE, "hacia": promocion.HACIA, "prs": []}
        if not base["configurada"]:
            return self.json(200, base)
        try:
            return self.json(200, {**base, "prs": promocion.listar()})
        except promocion.SinPromocion as exc:
            return self.fail(503, str(exc))

    def _promocion_abrir(self, p: Pedido):
        from . import promocion
        try:
            return self.json(200, promocion.abrir(p.usuario["username"]))
        except promocion.SinPromocion as exc:
            return self.fail(503, str(exc))

    def _pipeline_historial(self, p: Pedido):
        from .web import pipeline
        return self.json(200, {"evaluations": pipeline.history()})

    def _token_pipeline(self, p: Pedido):
        from .web import pipeline
        obj = self.json_body(4096)
        return self.json(200, pipeline.update_token(obj.get("repository"), obj.get("action"), p.usuario["username"]))

    # ---------------------------------------------------------------- pantallas de v3

    def _variantes_ver(self, p: Pedido):
        from .web import variants
        return self.json(200, variants.listing())

    def _programaciones_ver(self, p: Pedido):
        from .web import schedules
        return self.json(200, {"items": schedules.listing(p.usuario["username"])})

    def _backlog(self, p: Pedido):
        from .web.backlog import listing
        return self.json(200, {"items": listing()})

    def _buscar_hallazgos(self, p: Pedido):
        from .web.findings_search import search
        return self.json(200, search(p.query))

    def _controles_ver(self, p: Pedido):
        from .web.control_library import controls, recipes
        return self.json(200, {"controls": controls(product=p.query.get("product", [""])[0]), "recipes": recipes(),
                               "pending_images": [label for motor, (label, _) in engines.extended.CATALOG.items()
                                                  if motor not in engines.enabled_names()]})

    def _controles_guardar(self, p: Pedido):
        from .web.control_library import controls
        obj = self.json_body(4096)
        selected = obj.get("defaults", False)
        result = controls(selected, product=obj.get("product"))
        auth.audit(p.usuario["username"], "ajustes.controles", ",".join(selected))
        return self.json(200, {"controls": result})

    def _reglas_ver(self, p: Pedido):
        from . import reglas_estado
        filtros = {k: p.query.get(k, [""])[0] for k in ("motor", "lenguaje", "owasp", "estado", "q", "limit", "offset")}
        try:
            return self.json(200, reglas_estado.consultar(filtros))
        except reglas_estado.EstadoInvalido as exc:
            return self.fail(400, str(exc))

    def _reglas_cambiar(self, p: Pedido):
        from . import reglas_estado
        obj = self.json_body(2048)
        actor = p.usuario["username"]
        try:
            antes, despues = reglas_estado.modificar(actor, obj.get("ambito"), obj.get("clave"),
                                                     obj.get("estado"), obj.get("severidad"))
        except reglas_estado.EstadoInvalido as exc:
            return self.fail(400, str(exc))
        return self.json(200, {"ambito": obj["ambito"], "clave": obj["clave"], "antes": antes, "despues": despues})

    def _control_comando(self, p: Pedido):
        control, action = p.m.groups()
        user = p.usuario
        from .control_commands import CambioConcurrente, guardar, parse
        obj = self.json_body(8192)
        try:
            value = parse(control, obj.get("command"), prueba=action == "test")
            if action == "test":
                eid = data.create("demo", "normal", source_name="Prueba de control · " + control,
                                  checks=[control], trial=(control, value))
                auth.audit(user["username"], "evaluacion.alta", eid, "prueba de comando " + control +
                           (": " + " ".join(value) if isinstance(value, list) else ""))
                return self.json(201, {"id": eid})
            return self.json(200, guardar(control, value, obj.get("previous"), user["username"]))
        except CambioConcurrente as exc:
            return self.fail(409, str(exc))
        except ValueError as exc:
            return self.fail(400, str(exc))

    def _curl_analizar(self, p: Pedido):
        from .curls import almacen
        obj = self.json_body(32 * 1024)
        return self.json(200, almacen.analizar_texto(obj.get("texto"), obj.get("permitir_tls_inseguro", False)))

    def _curl_ajustes(self, p: Pedido):
        from .curls import almacen
        if self.command == "POST":
            obj = self.json_body(16 * 1024)
            nuevos = almacen.exigir_confirmacion_hosts(obj.get("hosts_permitidos"), obj.get("confirmar_hosts_nuevos"))
            hosts = almacen.guardar_hosts_globales(obj.get("hosts_permitidos"))
            auth.audit(p.usuario["username"], "curls.hosts", "global", ",".join(hosts))
            if nuevos:
                auth.audit(p.usuario["username"], "curls.hosts.agregados", "global", ",".join(nuevos))
        else:
            hosts = almacen.hosts_globales()
        return self.json(200, {"hosts_permitidos": hosts, "secretos": almacen.secretos_disponibles()})

    def _curl_todas(self, p: Pedido):
        from .curls import almacen, migracion
        return self.json(200, {"pruebas": almacen.listar_todas(), "variables_catalogo": almacen.nombres_catalogo(),
                               "avisos_migracion": migracion.avisos_vigentes()})

    def _curl_plantillas(self, p: Pedido):
        from .curls import importar
        return self.json(200, {"plantillas": importar.catalogo()})

    def _curl_plantilla(self, p: Pedido):
        """Carga en un nodo las pruebas elegidas de una plantilla del catálogo de pruebas."""
        from .curls import almacen, importar
        objeto, usuario, cuerpo = p.m[1], p.usuario["username"], self.json_body(16 * 1024)
        host = str(cuerpo.get("host") or "").strip().lower()
        primera, nuevo = not almacen.listar_todas(), host not in almacen.hosts_globales()
        r = importar.importar(cuerpo.get("plantilla"), objeto, host, cuerpo.get("confirmar_hosts_nuevos") == [host],
                              cuerpo.get("nombres"), usuario)
        if nuevo:
            auth.audit(usuario, "curls.hosts.agregados", "curls", host)
        auth.audit(usuario, "curls.plantilla", objeto, f"{cuerpo.get('plantilla')} {host} creadas {r['creadas']}")
        return self.json(200, {**r, "aviso": almacen.AVISO_RED} if primera and r["creadas"] else r)

    def _curl_sistema(self, p: Pedido):
        """Variables que OMEGA completa sola para un nodo, con el valor de ejemplo del último escaneo de sus repositorios."""
        from .curls import almacen
        repos = almacen.repositorios_con_escaneo(p.m[1])  # una sola vez por request
        return self.json(200, {"sistema": almacen.variables_sistema(p.m[1], repos),
                               "repositorios": almacen.repositorios_para_mostrar(repos)})

    def _curl_pruebas(self, p: Pedido):
        """Lista, crea, lee, reemplaza, borra y ejecuta en seco las pruebas curl de un objeto evaluado."""
        from .curls import almacen
        objeto, usuario = p.m[1], p.usuario["username"]
        prueba = p.m[2] if p.m.re.groups >= 2 else None
        accion = p.m[3] if p.m.re.groups >= 3 else None
        try:
            if prueba is None:
                if self.command == "GET":
                    return self.json(200, {"pruebas": almacen.listar(objeto)})
                primera = not almacen.listar_todas()
                creada = almacen.guardar(objeto, self.json_body(300 * 1024).get("prueba"), usuario)
                auth.audit(usuario, "curls.alta", creada["id"], objeto)
                # Aviso de red solo con la primera prueba de la instalación: sin la red habilitada todas las evaluaciones salen parciales.
                return self.json(201, {**creada, "aviso": almacen.AVISO_RED} if primera else creada)
            if accion == "borrar":
                almacen.borrar(objeto, prueba, usuario)
                auth.audit(usuario, "curls.baja", prueba, objeto)
                return self.json(200, {"ok": True})
            if accion == "ejecutar":
                if not almacen.puede_ejecutar(prueba):
                    return self.fail(429, "Esperá unos segundos antes de volver a ejecutar esta prueba")
                cuerpo = self.json_body(16 * 1024)
                resultado = almacen.ejecutar(objeto, prueba, variables_dadas=cuerpo.get("variables"),
                                             repo=cuerpo.get("repositorio"))
                auth.audit(usuario, "curls.ejecucion", prueba, objeto + " " + resultado["estado"])
                return self.json(200, resultado)
            if self.command == "GET":
                return self.json(200, almacen.leer(objeto, prueba))
            nueva = almacen.guardar(objeto, self.json_body(300 * 1024).get("prueba"), usuario, id_=prueba)
            auth.audit(usuario, "curls.cambio", prueba, objeto + " rev " + str(nueva["revision"]))
            return self.json(200, nueva)
        except LookupError as exc:
            return self.fail(404, str(exc))

    def _evaluaciones_v3(self, p: Pedido):
        return self.json(200, {"evaluations": data.list_display()})

    def _panel(self, p: Pedido):
        from .web.portfolio import overview
        period = p.query.get("days", ["30"])[0]
        if period not in ("7", "30", "90"):
            return self.fail(400, "Período inválido")
        return self.json(200, overview(p.query.get("scope", [""])[0], int(period)))

    def _panel_datos(self, p: Pedido):
        from .web.dashboard import dashboard
        return self.json(200, dashboard(self.json_body(1024 * 1024)))

    def _programaciones(self, p: Pedido):
        user, path = p.usuario, p.ruta
        from .web import schedules
        obj = self.json_body(16384)
        try:
            if path.endswith("/schedules"):
                sid = schedules.save(obj, user["username"])
                accion = "programacion.cambio" if obj.get("id") else "programacion.alta"
                auth.audit(user["username"], accion, sid,
                           "alcance=" + str(obj.get("scope")) if obj.get("id") else "")
                return self.json(200, {"id": sid})
            if path.endswith(("/schedule-resume", "/schedule-delete")):
                action = path.rsplit("-", 1)[1]
                schedules.change(action, obj, user["username"])
                auth.audit(user["username"], "programacion." + action, obj["id"])
                return self.json(200, {"ok": True})
            if path.endswith("/schedule-pause"):
                schedules.pause(obj, user["username"])
                auth.audit(user["username"], "programacion.pausa", obj["id"])
                return self.json(200, {"paused": True})
            ev = data.get(str(obj.get("id", "")))
            if "motor" in obj and (obj.get("policy") != "missing" or not isinstance(obj["motor"], str)):
                raise EntradaInvalida("El motor solo se indica al reintentar una herramienta pendiente.")
            if ev and obj.get("policy") == "missing":
                child = data.retry_missing(ev, obj.get("motor"))
                auth.audit(user["username"], "evaluacion.reintento", child, "Origen " + ev["id"])
                return self.json(200, {"id": child})
            if not ev or obj.get("policy") not in ("branch", "snapshot"):
                raise EntradaInvalida("Evaluación o revisión inválida.")
            src = schedules.latest(ev["input_id"]) if obj["policy"] == "branch" else ev["input_id"]
            opts = {"checks": ev["checks"]} if ev["checks"] else {"motors": ev["motors"]}
            eid = data.create(src, "normal", ev["repository_id"], source_name=ev["source_name"], branch=ev["branch"], **opts)
            auth.audit(user["username"], "evaluacion.alta", eid, "Repetición de " + ev["id"])
            return self.json(201, {"id": eid})
        except ValueError as exc:
            return self.fail(400, str(exc))

    def _inspeccionar_git(self, p: Pedido):
        from .web.git_source import inspect_git
        from .web.backlog import funciones_deseadas
        try:
            return self.json(201, inspect_git(self.json_body(8192), funciones_deseadas()))
        except ValueError as exc:
            return self.fail(400, str(exc))

    def _inspeccionar_archivo(self, p: Pedido):
        from .web import source
        from .web.backlog import funciones_deseadas
        tmp = data.temp_input()
        try:
            self.read_body_to_file(data.MAX_ZIP, tmp)
            return self.json(201, source.inspect_file(tmp, self.headers.get("Content-Type", ""), funciones_deseadas()))
        finally:
            tmp.unlink(missing_ok=True)

    # ---------------------------------------------------------------- plan de análisis

    def _revisar_tecnologias(self, p: Pedido):
        from .web.source import revise
        return self.json(200, revise(self.json_body(16384)))

    def _variante_vista_previa(self, p: Pedido):
        from .web import variants
        obj = self.json_body(2048)
        return self.json(200, {"command": variants.preview(obj)})

    def _variantes(self, p: Pedido):
        from .web import variants
        obj = self.json_body(32768)
        if p.ruta.endswith("/launch"):
            key = variants.launch(obj)
        elif p.ruta.endswith("/profiles"):
            key = variants.save_profile(obj)
        else:
            key = variants.save_variant(obj, p.usuario["username"])
        auth.audit(p.usuario["username"], p.ruta.rsplit("/", 1)[1], key)
        return self.json(201, {"id": key})

    # ---------------------------------------------------------------- catálogo y arquitecturas

    def _catalogo_ver(self, p: Pedido):
        return self.json(200, {"nodes": catalog.nodes(), "collections": catalog.portfolios(),
                               "production_branches": catalog.production_branches()})

    def _catalogo_alta(self, p: Pedido):
        obj = self.json_body(4096)
        item = catalog.add(str(obj.get("kind", "")), obj.get("name"), obj.get("parent_id"))
        auth.audit(p.usuario["username"], "catalogo.alta", item["id"], item["kind"] + " " + item["name"])
        return self.json(201, {"node": item})

    def _coleccion_importar(self, p: Pedido):
        obj = self.json_body(65536)
        gid = catalog.import_portfolio(obj.get("name"), obj.get("component"), obj.get("repositories"))
        auth.audit(p.usuario["username"], "coleccion.importar", gid, "repositorios=" + str(len(obj["repositories"])))
        return self.json(200, {"id": gid})

    def _rama_productiva(self, p: Pedido):
        obj = self.json_body(4096)
        catalog.set_production_branch(obj.get("repo"), obj.get("branch"))
        auth.audit(p.usuario["username"], "rama.productiva", obj["repo"], obj["branch"])
        return self.json(200, {"saved": True})

    def _repositorio_arquitectura(self, p: Pedido):
        from .web import arquitectura_vista
        eid = (p.query.get("evaluation") or [None])[0]
        if eid is not None and not EID.fullmatch(eid):
            return self.fail(400, "Evaluación inválida")
        try:
            if p.m[2] == "architecture":
                result = arquitectura_vista.vista(p.m[1], eid)
                return self.json(200, result) if result else self.fail(404, "Repositorio no encontrado")
            fragment = arquitectura_vista.diagramas(p.m[1], eid)
        except ValueError as exc:
            return self.fail(404, str(exc))
        if fragment is None:
            return self.fail(404, "Este repositorio todavía no tiene una evaluación con evidencia")
        return self.reply(200, fragment, "text/html; charset=utf-8")

    def _arquitectura_ver(self, p: Pedido):
        diagram = architecture.get(p.m[1])
        return self.json(200, diagram) if diagram else self.fail(404, "Repositorio no encontrado")

    def _arquitectura_guardar(self, p: Pedido):
        user = p.usuario
        obj = self.json_body(256 * 1024)
        try:
            saved = architecture.save(p.m[1], obj.get("revision"), obj,
                                      can_validate="aprobar" in user["permissions"])
        except architecture.RevisionConflict as exc:
            return self.fail(409, str(exc))
        auth.audit(user["username"], "arquitectura.revision", p.m[1], "revisión " + str(saved.get("revision")))
        return self.json(200, saved)

    def _arquitectura_conciliar(self, p: Pedido):
        obj = self.json_body(1024)
        eid, expected = str(obj.get("evaluation_id", "")), obj.get("revision")
        if expected is not None and (isinstance(expected, bool) or not isinstance(expected, int)):
            return self.fail(400, "Revisión esperada inválida")
        try:
            if obj.get("preview") is True:
                return self.json(200, architecture.preview(p.m[1], eid))
            return self.json(200, architecture.reconcile(p.m[1], eid, p.usuario["username"], expected))
        except ValueError as exc:
            return self.fail(409, str(exc))

    # ---------------------------------------------------------------- evaluaciones

    def _evaluaciones_listar(self, p: Pedido):
        repo = (p.query.get("repository") or [None])[0]
        if repo is not None and not re.fullmatch(r"cat-[a-f0-9]{20}", repo):
            return self.fail(400, "Repositorio inválido")
        return self.json(200, {"evaluations": data.list_evaluations(repo)})

    def _evaluacion_alta(self, p: Pedido):
        obj = self.json_body(8192)
        repository_id = obj.get("repository_id")
        if repository_id is not None and not isinstance(repository_id, str):
            return self.fail(400, "Identificador de repositorio inválido")
        eid = data.create(str(obj.get("input_id", "")), str(obj.get("priority", "")),
                          repository_id=repository_id, source_name=obj.get("source_name", ""),
                          branch=obj.get("branch", ""), motors=obj.get("motors"), checks=obj.get("checks"))
        auth.audit(p.usuario["username"], "evaluacion.alta", eid,
                   "fuente=" + str(obj.get("input_id", "")) + " prioridad=" + str(obj.get("priority", "")))
        return self.json(201, {"id": eid, "state": "queued"})

    def _evaluacion_cancelar(self, p: Pedido):
        if data.get(p.m[1]) is None:
            return self.fail(404, "Evaluación inexistente")
        changed = data.cancel(p.m[1])
        auth.audit(p.usuario["username"], "evaluacion.cancelacion", p.m[1], "solicitada" if changed else "sin efecto")
        return self.json(200, {"requested": changed, "state": data.state(p.m[1])})

    def _evaluacion_borrar(self, p: Pedido):
        if self.json_body(512).get("confirm") is not True:
            return self.fail(400, "Confirmá el borrado de la evaluación.")
        try:
            cleaned = data.delete_evaluation(p.m[1], p.usuario["username"])
        except EntradaInvalida as exc:
            return self.fail(409, str(exc))
        if cleaned is None:
            return self.fail(404, "Evaluación inexistente")
        return self.json(200, {"deleted": True, "cleanup_pending": not cleaned})

    def _contrato_ejecucion(self, p: Pedido):
        ev = data.get(p.m[1])
        if ev is None:
            return self.fail(404, "Evaluación inexistente")
        from .web.schedules import source_info
        row = source_info(ev["input_id"])
        return self.json(200, {"schema": "omega.runtime.v1", "evaluation": ev["id"],
                               "product": ev["product"], "component": ev["component"],
                               "branch": row["requested_ref"] if row else ev["branch"],
                               "repository": row["repository"] if row else None,
                               "commit": row["revision"] if row else None,
                               "state": ev["state"], "artifacts": ev["artifacts"]})

    def _normalizado(self, p: Pedido):
        baseline_branch = ((p.query.get("baseline_branch") or [""])[0]).strip() or None
        if baseline_branch is not None and (len(baseline_branch) > 120 or any(ord(c) < 32 for c in baseline_branch)):
            return self.fail(400, "Rama base inválida")
        result = analisis.analyze(p.m[1], baseline_branch=baseline_branch)
        return self.json(200, result) if result else self.fail(404, "Evaluación no encontrada")

    def _informe(self, p: Pedido):
        eid, kind = p.m[1], p.m[2]
        result = None
        try:
            data.open_input(eid).close()
        except (OSError, ValueError):
            # El archivo analizado ya se borró: se sirve el último informe guardado.
            result = informes_guardados.ultimo_contenido(eid, kind)
        result = result or reporting.report(eid, kind)
        if not result:
            return self.fail(404, "Evaluación no encontrada")
        fmt = (p.query.get("format") or ["html"])[0]
        download = p.query.get("download") == ["1"]
        if fmt == "openapi" and kind == "tecnico":
            from .web import report
            try:
                document = report.openapi_evaluacion(result)
            except ValueError:
                return self.fail(409, "No se pudo generar OpenAPI: inventario de código no disponible")
            return self.json(200, document, {"Content-Disposition": f'attachment; filename="omega-{eid}-openapi.json"'})
        if fmt == "json":
            headers = {"Content-Disposition": f'attachment; filename="omega-{eid}-{kind}.json"'} if download else None
            return self.json(200, result, headers)
        if fmt == "pdf":
            name = f"omega-{eid}-{kind}.pdf"
            return self.reply(200, reporting.as_pdf(result), "application/pdf",
                              {"Content-Disposition": 'attachment; filename="' + name + '"'})
        if fmt == "v3" and kind == "tecnico":
            from .web import report
            headers = {"Content-Security-Policy": report.POLICY}
            if download:
                headers["Content-Disposition"] = f'attachment; filename="informe-omega-{eid}.html"'
            return self.reply(200, report.render(result), "text/html; charset=utf-8", headers)
        return self.reply(200, reporting.as_html(result), "text/html; charset=utf-8")

    def _avisos_listar(self, p: Pedido):
        return self.json(200, {"avisos": avisos.pendientes()})

    def _aviso_visto(self, p: Pedido):
        return self.json(200, avisos.marcar_visto(p.usuario["username"], p.m[1]))

    def _avisos_ajustes_ver(self, p: Pedido):
        return self.json(200, avisos.configuracion())

    def _avisos_ajustes_guardar(self, p: Pedido):
        try:
            return self.json(200, avisos.guardar(p.usuario["username"], self.json_body(4096)))
        except boveda.SinBoveda:
            return self.fail(503, "La bóveda no está disponible: el webhook ya está en la bóveda y no se baja a texto claro")

    def _versiones_listar(self, p: Pedido):
        try:
            return self.json(200, {"reports": informes_guardados.listing(
                (p.query.get("evaluation") or [None])[0], (p.query.get("state") or [None])[0])})
        except informes_guardados.ApprovalError as exc:
            return self.fail(400, str(exc))

    def _versiones_de_evaluacion(self, p: Pedido):
        # Acotada por camino: el alcance del lector la habilita igual que al resto de la evaluación.
        return self.json(200, {"reports": informes_guardados.listing(p.m[1])})

    def _version_ver(self, p: Pedido):
        item = informes_guardados.get(p.m[1], with_content=True)
        return self.json(200, item) if item else self.fail(404, "Versión inexistente")

    def _version_documento(self, p: Pedido):
        item = informes_guardados.rendered(p.m[1])
        if not item:
            return self.fail(404, "Versión inexistente")
        if p.m[2] == "pdf":
            name = f"omega-{item['id']}-{item['report_type']}-v{item['approval_record']['version']}.pdf"
            return self.reply(200, reporting.as_pdf(item), "application/pdf",
                              {"Content-Disposition": 'attachment; filename="' + name + '"'})
        return self.reply(200, reporting.as_html(item), "text/html; charset=utf-8")

    def _version_borrador(self, p: Pedido):
        try:
            return self.json(201, informes_guardados.create_draft(p.usuario["username"], p.m[1], p.m[2]))
        except informes_guardados.ApprovalError as exc:
            return self.fail(409, str(exc))

    def _version_accion(self, p: Pedido):
        # Enviar a revisión es del analista; decidir y publicar, del revisor.
        actor, rid, accion = p.usuario["username"], p.m[1], p.m[2]
        if accion != "submit" and "aprobar" not in p.usuario["permissions"]:
            return self.denegar(HTTPStatus.FORBIDDEN, "Tu rol no permite esta acción", "rol_sin_permiso", actor)
        try:
            if accion == "submit":
                return self.json(200, informes_guardados.submit(actor, rid))
            if accion == "publish":
                return self.json(200, informes_guardados.publish(actor, rid))
            obj = self.json_body(8192)
            return self.json(200, informes_guardados.review(actor, rid, str(obj.get("decision", "")),
                                                            obj.get("justification")))
        except informes_guardados.ApprovalError as exc:
            return self.fail(409, str(exc))

    def _evaluacion_ver(self, p: Pedido):
        result = data.get(p.m[1])
        if not result:
            return self.fail(404, "Evaluación no encontrada")
        from .web.schedules import source_info
        result["revision"] = source_info(result["input_id"])
        result["requested_by"] = (auth.primer_actor(p.m[1], "evaluacion.alta")
                                  or auth.primer_actor(p.m[1], "evaluacion.reintento"))
        return self.json(200, result)

    def _artefacto(self, p: Pedido):
        try:
            content = data.artifact_bytes(p.m[1], p.m[2])
        except ValueError:
            return self.fail(404, "Artefacto no encontrado")
        return self.reply(200, content, "application/json")

    def log_message(self, fmt: str, *args: object) -> None:
        print("OMEGA HTTP:", fmt % args, flush=True)


H = Handler

# Tabla de rutas. Acceso: PUBLICO, INTERNO, CI_O_LEER o el permiso de rol que exige la sesión.
# Una ruta con permiso distinto según la acción se declara una vez por acción.
RUTAS: tuple[Ruta, ...] = (
    # Públicas: estado, interfaz y redirecciones.
    Ruta("GET", "/salud", PUBLICO, H._salud, "Estado del Core"),
    Ruta("GET", "/api/version", PUBLICO, H._version, "Versión de OMEGA y motores habilitados"),
    Ruta("GET", "/", PUBLICO, H._a_v3),
    Ruta("GET", "/v2", PUBLICO, H._a_v3),
    Ruta("GET", PATH_V2, PUBLICO, H._a_v3),
    *(Ruta("GET", ruta, PUBLICO, H._estatico) for ruta in ESTATICOS),
    Ruta("GET", "/v3/diagramas.css", PUBLICO, H._diagramas_css),
    # Internas: Jobs de transferencia con la credencial de su evaluación.
    Ruta("GET", PATH_INPUT, INTERNO, H._interna_entrada, "Fuente a analizar (ZIP) para el Job de la evaluación"),
    Ruta("GET", PATH_INTERNAL_ART, INTERNO, H._interna_artefacto, "SBOM o SARIF de la evaluación, para los motores que dependen de ellos"),
    Ruta("POST", PATH_RESULT, INTERNO, H._interna_resultado, "Resultado de un motor"),
    Ruta("POST", PATH_INTERNAL_CURLS, INTERNO, H._interna_curls, "Ejecutar las pruebas curl de la evaluación (pedido del Worker)"),
    # Sesión y SSO.
    Ruta("GET", "/api/session", PUBLICO, H._sesion_actual, "Usuario de la sesión actual"),
    Ruta("POST", "/api/session", PUBLICO, H._sesion_ingresar, "Iniciar sesión con usuario y contraseña locales"),
    Ruta("POST", "/api/session/logout", PUBLICO, H._sesion_salir, "Cerrar la sesión"),
    Ruta("POST", "/api/session/password", PUBLICO, H._clave_propia, "Cambiar la contraseña propia (obligatorio en el primer ingreso del admin inicial)"),
    Ruta("POST", "/api/session/mfa/setup", PUBLICO, H._mfa_iniciar, "Iniciar el alta de la verificación en dos pasos (TOTP) propia"),
    Ruta("POST", "/api/session/mfa/enable", PUBLICO, H._mfa_activar, "Confirmar el código TOTP y recibir los códigos de recuperación"),
    Ruta("POST", "/api/session/mfa/disable", PUBLICO, H._mfa_desactivar, "Desactivar la verificación en dos pasos propia"),
    Ruta("GET", "/api/oidc/status", PUBLICO, H._oidc_estado, "Estado del ingreso con Entra ID"),
    Ruta("GET", "/api/oidc/login", PUBLICO, H._oidc_ingreso, "Iniciar el ingreso con Entra ID (redirección)"),
    Ruta("GET", "/api/oidc/callback", PUBLICO, H._oidc_regreso, "Regreso desde Entra ID", ("state", "code", "error")),
    Ruta("GET", "/api/settings/sso", "ajustes", H._sso_ver, "Configuración de SSO"),
    Ruta("POST", "/api/settings/sso", "ajustes", H._sso_guardar, "Guardar la configuración de SSO"),
    # Usuarios, alcance y auditoría.
    Ruta("GET", "/api/users", "usuarios", H._usuarios_listar, "Usuarios y roles"),
    Ruta("POST", "/api/users", "usuarios", H._usuario_alta, "Crear un usuario local"),
    Ruta("POST", PATH_USER, "usuarios", H._usuario_cambio, "Cambiar rol, estado o contraseña de un usuario, o desactivar su verificación en dos pasos"),
    Ruta("POST", PATH_USER_SCOPE, "usuarios", H._alcance_asignar, "Asignar productos y colecciones a un lector"),
    Ruta("GET", "/api/audit", "auditoria", H._auditoria_ver, "Registro de auditoría"),
    Ruta("GET", "/api/openapi.json", "ajustes", H._openapi, "Esta especificación OpenAPI"),
    *(Ruta("GET", ruta, "ajustes", H._swagger) for ruta in SWAGGER),
    # DefectDojo, tokens e inteligencia de explotación.
    Ruta("GET", "/api/settings/defectdojo", "leer", H._dojo_ajustes_ver, "Configuración del envío a DefectDojo (sin el token)"),
    Ruta("POST", "/api/settings/defectdojo", "ajustes", H._dojo_ajustes_guardar, "Guardar la configuración de DefectDojo"),
    Ruta("POST", "/api/settings/defectdojo/token", "ajustes", H._token_guardar, "Cargar o quitar el token de DefectDojo (va a un Secret)"),
    Ruta("GET", "/api/boveda", "evaluar", H._boveda_listar, "Alias de la bóveda del entorno con su último test (nunca valores)", ("source_type",)),
    Ruta("POST", "/api/boveda", "ajustes", H._boveda_definir, "Definir o rotar un secreto de la bóveda (el valor no vuelve)"),
    Ruta("POST", PATH_BOVEDA, "ajustes", H._boveda_accion, "Probar o borrar un secreto de la bóveda"),
    Ruta("GET", PATH_DOJO, "leer", H._dojo_envios, "Envíos a DefectDojo de la evaluación y datos que faltan"),
    Ruta("POST", PATH_DOJO, "aprobar", H._dojo_enviar, "Enviar los hallazgos de la evaluación a DefectDojo"),
    Ruta("GET", PATH_DOJO_RESUMEN, "leer", H._dojo_resumen, "Vista previa de lo que se enviaría a DefectDojo"),
    Ruta("GET", PATH_DAST, "leer", H._dast_ver, "Resultados de la validación dinámica (DAST) de la evaluación"),
    Ruta("POST", PATH_DAST, "evaluar", H._dast_guardar, "Importar resultados DAST y registrar su procedencia"),
    Ruta("GET", "/api/settings/almacenamiento", "ajustes", H._almacenamiento_ver, "Uso del volumen de fuentes y retención vigente"),
    Ruta("POST", "/api/settings/almacenamiento", "ajustes", H._almacenamiento_guardar, "Cambiar los días de retención de las fuentes"),
    Ruta("POST", "/api/settings/almacenamiento/limpiar", "ajustes", H._almacenamiento_guardar, "Simular (sin ejecutar) o liberar las fuentes vencidas"),
    Ruta("GET", "/api/settings/inteligencia", "leer", H._inteligencia_ver, "Estado de las bases KEV y EPSS"),
    Ruta("POST", "/api/settings/inteligencia", "ajustes", H._inteligencia_guardar, "Activar o desactivar la inteligencia de explotación"),
    Ruta("POST", "/api/settings/inteligencia/refresh", "ajustes", H._inteligencia_guardar, "Actualizar ahora las bases KEV y EPSS"),
    Ruta("GET", "/api/settings/bases", "ajustes", H._bases_ver, "Estado de las bases offline de Trivy, Grype y OSV"),
    Ruta("POST", "/api/settings/bases/actualizar", "ajustes", H._bases_actualizar, "Actualizar la base offline de Trivy, Grype u OSV"),
    Ruta("GET", "/api/v3/git-providers", "leer", H._proveedores_ver, "Proveedores Git habilitados"),
    Ruta("POST", "/api/v3/git-providers", "ajustes", H._proveedores_guardar, "Elegir los proveedores Git habilitados"),
    # Compuerta y pipeline.
    Ruta("GET", PATH_GATE, CI_O_LEER, H._compuerta, "Resultado de la compuerta para el pipeline"),
    Ruta("GET", PATH_OPA, "leer", H._gate_opa, "Decisión del gate OPA (policies/omega_gate.rego) para una evaluación", ("fail_on",)),
    Ruta("POST", "/api/opa/simular", "ajustes", H._opa_simular, "Simular el gate anti-SSRF de OPA sobre un pedido curl, sin enviarlo"),
    Ruta("GET", "/v3/novedades.json", "leer", H._novedades, "Últimos PRs incluidos en la versión desplegada"),
    Ruta("GET", "/api/admin/imagenes", "ajustes", H._imagenes, "Imágenes de los motores fijadas por @sha256"),
    Ruta("GET", "/api/admin/promocion", "ajustes", H._promocion_ver, "PR de promoción desa → main abiertos"),
    Ruta("POST", "/api/admin/promocion", "ajustes", H._promocion_abrir, "Abrir el PR de promoción desa → main"),
    Ruta("GET", "/api/v3/pipeline", "leer", H._pipeline_historial, "Historial de evaluaciones del pipeline"),
    Ruta("POST", "/api/v3/pipeline-token", "ajustes", H._token_pipeline, "Emitir o revocar el token de CI de un repositorio"),
    # Pantallas de v3.
    Ruta("GET", "/api/v3/variants", "leer", H._variantes_ver, "Variantes y perfiles de escaneo"),
    Ruta("GET", "/api/v3/schedules", "evaluar", H._programaciones_ver, "Programaciones del usuario"),
    Ruta("GET", "/api/v3/backlog", "leer", H._backlog, "Backlog de cobertura (funciones sin herramienta)"),
    Ruta("GET", "/api/v3/findings-search", "leer", H._buscar_hallazgos, "Buscar hallazgos",
         ("q", "run", "finding", "offset", "current", "scope", "from", "to", "production", "ids", "severity",
          "priority", "product=producto_hallazgo", "repo", "engine", "kev", "group")),
    Ruta("GET", "/api/v3/controls", "leer", H._controles_ver, "Biblioteca de controles", ("product",)),
    Ruta("POST", "/api/v3/controls", "ajustes", H._controles_guardar, "Guardar los controles por defecto"),
    Ruta("GET", "/api/controles/reglas", "leer", H._reglas_ver, "Catálogo de reglas SAST con su estado efectivo",
         ("motor=motor_regla", "lenguaje", "owasp", "estado=estado_regla", "q", "limit", "offset")),
    Ruta("PATCH", "/api/controles/reglas", "ajustes", H._reglas_cambiar, "Cambiar el estado de una regla SAST o de una categoría OWASP"),
    Ruta("POST", PATH_CONTROL_TEST, "evaluar", H._control_comando, "Probar el comando editado de un control"),
    Ruta("POST", PATH_CONTROL_COMMAND, "ajustes", H._control_comando, "Guardar el comando editado de un control"),
    Ruta("POST", "/api/curls/analizar", "ajustes", H._curl_analizar, "Analizar un curl pegado, sin guardarlo ni ejecutarlo"),
    Ruta("GET", "/api/curls/ajustes", "ajustes", H._curl_ajustes, "Hosts permitidos globales de las pruebas curl"),
    Ruta("POST", "/api/curls/ajustes", "ajustes", H._curl_ajustes, "Cambiar los hosts permitidos globales de las pruebas curl"),
    Ruta("GET", "/api/curls", "leer", H._curl_todas, "Todas las pruebas curl, las variables del sistema y los avisos de la migración de variables"),
    Ruta("GET", "/api/curls/plantillas", "ajustes", H._curl_plantillas, "Catálogo de pruebas curl listas para cargar"),
    Ruta("POST", PATH_CURL_PLANTILLA, "ajustes", H._curl_plantilla, "Cargar en un nodo pruebas curl del catálogo de pruebas"),
    Ruta("GET", PATH_CURL_SISTEMA, "ajustes", H._curl_sistema, "Variables que OMEGA completa sola en las pruebas curl de un nodo"),
    Ruta("GET", PATH_CURLS, "leer", H._curl_pruebas, "Pruebas curl de un objeto evaluado"),
    Ruta("POST", PATH_CURLS, "ajustes", H._curl_pruebas, "Crear una prueba curl"),
    Ruta("GET", PATH_CURL, "leer", H._curl_pruebas, "Leer una prueba curl"),
    Ruta("POST", PATH_CURL, "ajustes", H._curl_pruebas, "Reemplazar una prueba curl (revisión nueva)"),
    Ruta("POST", PATH_CURL_BORRAR, "ajustes", H._curl_pruebas, "Borrar una prueba curl"),
    Ruta("POST", PATH_CURL_EJECUTAR, "evaluar", H._curl_pruebas, "Ejecutar en seco una prueba curl"),
    Ruta("GET", "/api/v3/evaluations", "leer", H._evaluaciones_v3, "Evaluaciones para las pantallas de v3"),
    Ruta("GET", "/api/v3/overview", "leer", H._panel, "Panel general", ("days", "scope")),
    Ruta("POST", "/api/v3/dashboard", "leer", H._panel_datos, "Datos del tablero para una selección"),
    Ruta("POST", "/api/v3/schedules", "evaluar", H._programaciones, "Crear o modificar una programación"),
    Ruta("POST", "/api/v3/schedule-pause", "evaluar", H._programaciones, "Pausar una programación"),
    Ruta("POST", "/api/v3/schedule-resume", "evaluar", H._programaciones, "Reanudar una programación"),
    Ruta("POST", "/api/v3/schedule-delete", "evaluar", H._programaciones, "Borrar una programación"),
    Ruta("POST", "/api/v3/repeat", "evaluar", H._programaciones, "Repetir una evaluación"),
    Ruta("POST", "/api/v3/inspect-git", "evaluar", H._inspeccionar_git, "Preparar una fuente desde un repositorio Git"),
    Ruta("POST", "/api/v3/inspect", "evaluar", H._inspeccionar_archivo, "Preparar una fuente desde un ZIP o tar.gz"),
    # Plan de análisis.
    Ruta("POST", "/api/v3/revise-technologies", "evaluar", H._revisar_tecnologias, "Corregir las tecnologías detectadas"),
    Ruta("POST", "/api/v3/variant-preview", "leer", H._variante_vista_previa, "Vista previa del comando de una variante"),
    Ruta("POST", "/api/v3/variants", "ajustes", H._variantes, "Guardar una variante de escaneo"),
    Ruta("POST", "/api/v3/profiles", "ajustes", H._variantes, "Guardar un perfil de escaneo"),
    Ruta("POST", "/api/v3/launch", "evaluar", H._variantes, "Lanzar una evaluación desde el plan de análisis"),
    # Catálogo y arquitecturas.
    Ruta("GET", "/api/catalog", "leer", H._catalogo_ver, "Catálogo: instituciones, productos, componentes y repositorios"),
    Ruta("POST", "/api/catalog", "catalogo", H._catalogo_alta, "Agregar un nodo al catálogo"),
    Ruta("POST", "/api/catalog/collections", "catalogo", H._coleccion_importar, "Importar una colección de repositorios"),
    Ruta("POST", "/api/v3/production-branch", "catalogo", H._rama_productiva, "Fijar la rama productiva de un repositorio"),
    Ruta("GET", PATH_REPO_ARCH, "leer", H._repositorio_arquitectura, "Arquitectura o diagramas de un repositorio", ("evaluation",)),
    Ruta("GET", PATH_ARCH, "leer", H._arquitectura_ver, "Arquitectura validada de un repositorio"),
    Ruta("POST", PATH_ARCH, "arquitectura", H._arquitectura_guardar, "Guardar una revisión de la arquitectura"),
    Ruta("POST", PATH_ARCH_RECONCILE, "arquitectura", H._arquitectura_conciliar, "Conciliar la arquitectura con una evaluación"),
    # Evaluaciones, informes y artefactos.
    Ruta("GET", "/api/evaluations", "leer", H._evaluaciones_listar, "Evaluaciones", ("repository",)),
    Ruta("POST", "/api/evaluations", "evaluar", H._evaluacion_alta, "Crear una evaluación"),
    Ruta("POST", PATH_CANCEL, "evaluar", H._evaluacion_cancelar, "Cancelar una evaluación"),
    Ruta("POST", PATH_EVAL_DELETE, "ajustes", H._evaluacion_borrar, "Eliminar una evaluación finalizada"),
    Ruta("GET", PATH_RUNTIME, "leer", H._contrato_ejecucion, "Contrato de ejecución y procedencia de la evaluación"),
    Ruta("GET", PATH_EVAL_CURLS, "leer", H._evaluacion_curls, "Resultados de las pruebas curl de una evaluación"),
    Ruta("GET", PATH_EVAL_CURL_CAPTURA, "leer", H._evaluacion_curl_captura, "Captura SVG de una prueba curl de la evaluación"),
    Ruta("GET", PATH_NORMALIZED, "leer", H._normalizado, "Hallazgos normalizados y priorizados"),
    Ruta("GET", PATH_REPORT, "leer", H._informe, "Informe de la evaluación en HTML, PDF o JSON", ("format", "download")),
    Ruta("GET", "/api/avisos", "leer", H._avisos_listar, "Avisos de hallazgos críticos sin marcar como vistos"),
    Ruta("POST", PATH_AVISO, "evaluar", H._aviso_visto, "Marcar como visto el aviso de hallazgos críticos de una evaluación"),
    Ruta("GET", "/api/settings/avisos", "ajustes", H._avisos_ajustes_ver, "Canal de salida de los avisos críticos (sin la URL)"),
    Ruta("POST", "/api/settings/avisos", "ajustes", H._avisos_ajustes_guardar, "Configurar o quitar el webhook de los avisos críticos"),
    Ruta("POST", PATH_DRAFT, "borrador", H._version_borrador, "Congelar una versión del informe como borrador"),
    Ruta("GET", "/api/reports", "leer", H._versiones_listar, "Versiones de informe", ("evaluation", "state")),
    Ruta("GET", PATH_EVAL_VERSIONS, "leer", H._versiones_de_evaluacion, "Versiones de informe de una evaluación"),
    Ruta("GET", PATH_VERSION, "leer", H._version_ver, "Versión de informe con su contenido congelado"),
    Ruta("GET", PATH_VERSION_DOC, "leer", H._version_documento, "Versión de informe en HTML o PDF con su registro editorial"),
    Ruta("POST", PATH_VERSION_ACTION, "borrador", H._version_accion,
         "Enviar a revisión (analista), aprobar o rechazar con cuatro ojos, o publicar (revisor)"),
    Ruta("GET", PATH_EVAL, "leer", H._evaluacion_ver, "Detalle de una evaluación"),
    Ruta("GET", PATH_ART, "leer", H._artefacto, "Evidencia cruda de un motor"),
)

_EXACTAS = {(r.metodo, r.patron): r for r in RUTAS if isinstance(r.patron, str)}
_PATRONES = [r for r in RUTAS if not isinstance(r.patron, str)]


def buscar(metodo: str, ruta: str) -> tuple[Ruta | None, re.Match | None]:
    """La ruta que atiende el pedido, o (None, None)."""
    if (encontrada := _EXACTAS.get((metodo, ruta))) is not None:
        return encontrada, None
    for candidata in _PATRONES:
        if candidata.metodo == metodo and (m := candidata.patron.fullmatch(ruta)):
            return candidata, m
    return None, None


class Servidor(ThreadingHTTPServer):
    # El valor por omisión de socketserver (5) descarta SYN cuando el navegador abre varias conexiones a la vez y el hilo
    # de accept() tarda en ser atendido; el cliente reintenta tras 1, 3, 7... s y la navegación parece colgada.
    request_queue_size = 128


def main() -> None:
    config.arrancar("core")
    data.initialize()
    auth.initialize()
    auth.revisar_cifrado_totp()
    informes_guardados.initialize()
    alcance.initialize()
    inteligencia.initialize()
    defectdojo.initialize()
    avisos.initialize()
    avisos.revisar_arranque()
    oidc.initialize()
    import threading
    stop = threading.Event()
    from .web import pipeline, schedules
    pipeline.initialize()
    schedules.initialize()
    threading.Thread(target=schedules.background,args=(stop,),daemon=True,name="agenda").start()
    threading.Thread(target=data.background,args=(stop,),daemon=True,name="retencion").start()
    if config.INTELIGENCIA_FONDO:
        threading.Thread(target=inteligencia.background, args=(stop,), daemon=True, name="inteligencia").start()
    threading.Thread(target=defectdojo.background, args=(stop,), daemon=True, name="defectdojo").start()
    threading.Thread(target=avisos.background, args=(stop,), daemon=True, name="avisos").start()
    server = Servidor(("0.0.0.0", config.PORT), Handler)
    print("OMEGA Core: acceso local con identidad y roles", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
