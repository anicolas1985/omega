"""Foto del acceso de la API: qué responde cada ruta a cada identidad.

Recorre una muestra concreta de cada ruta del Core con identidades distintas (anónimo, sin cabecera CSRF,
token de CI inválido y una sesión por rol) contra el Core HTTP real, en proceso y sobre una base temporal.
Solo registra la clase de respuesta: el motivo del rechazo cuando lo corta el control de acceso, o
«atendida <código>» cuando el pedido llega a la ruta. La foto guardada en `foto_rutas.json` es la
referencia: un cambio en el control de acceso de cualquier ruta aparece como diferencia.

Para regenerarla de forma deliberada: `python3 tests/rutas_muestra.py --escribir`.
"""
from __future__ import annotations

import http.cookiejar
import json
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

RAIZ = Path(__file__).resolve().parent
sys.path.insert(0, str(RAIZ.parent))
FOTO = RAIZ / "foto_rutas.json"

EV = "ev-" + "0" * 20
CAT = "cat-" + "0" * 20
CU = "cu-" + "0" * 20
INF = "inf-" + "0" * 20
USUARIO = "usuario.prueba"
CLAVE_ADMIN = "clave-inicial-de-foto-2026"

GET = [
    "/salud", "/api/version", "/api/settings/almacenamiento", "/", "/v3", "/v3/app.js", "/v3/style.css", "/v3/profiles.js", "/v3/pipeline.js", "/v3/dast.js",
    "/v3/arquitectura.js", "/v3/administracion.js", "/v3/reglas.js", "/v3/diagramas.css", "/v2", "/v2/viejo",
    "/v3/api", "/v3/swagger.js", "/v3/swagger.css", "/v3/vendor/swagger-ui/swagger-ui-bundle.js",
    "/v3/vendor/swagger-ui/swagger-ui.css",
    f"/internal/input/{EV}", f"/internal/artifact/{EV}/cdxgen", f"/internal/artifact/{EV}/semgrep",
    "/api/session", "/api/oidc/status", "/api/oidc/login", "/api/oidc/callback", "/api/settings/sso",
    "/api/users", "/api/settings/defectdojo", f"/api/evaluations/{EV}/defectdojo",
    f"/api/evaluations/{EV}/defectdojo/resumen", f"/api/evaluations/{EV}/dast", f"/api/evaluations/{EV}/curls", f"/api/evaluations/{EV}/curls/{CU}/captura.svg", "/api/settings/inteligencia", "/api/settings/bases", "/api/audit", "/api/openapi.json",
    f"/api/evaluations/{EV}/gate", f"/api/evaluations/{EV}/opa", "/api/admin/imagenes", "/api/admin/promocion",
    "/api/v3/pipeline", "/api/v3/variants", "/api/v3/git-providers", "/api/v3/schedules", "/api/v3/backlog",
    "/api/v3/findings-search", "/api/v3/controls", "/api/controles/reglas", "/api/v3/evaluations", "/api/v3/overview",
    "/api/catalog", f"/api/v3/repositories/{CAT}/architecture", f"/api/v3/repositories/{CAT}/diagrams",
    f"/api/architectures/{CAT}", "/api/curls/ajustes", "/api/curls", f"/api/objetos/{CAT}/curls-sistema", f"/api/objetos/{CAT}/curls", f"/api/objetos/{CAT}/curls/{CU}", "/api/curls/plantillas", "/api/boveda",
    "/api/evaluations", f"/api/evaluations/{EV}/runtime-contract", f"/api/evaluations/{EV}/normalized",
    f"/api/evaluations/{EV}/reports/tecnico", f"/api/evaluations/{EV}", f"/api/evaluations/{EV}/artifacts/cdxgen",
    "/api/reports", f"/api/evaluations/{EV}/report-versions", f"/api/reports/{INF}", f"/api/reports/{INF}/html", "/api/avisos", "/api/settings/avisos", "/v3/novedades.json",
    # Rutas inexistentes: el rechazo tiene que seguir siendo el mismo.
    "/api/no-existe", "/v3/no-existe.js", "/internal/no-existe",
]

POST = [
    "/api/admin/promocion",
    f"/api/evaluations/{EV}/dast",
    f"/internal/result/{EV}/cdxgen", f"/internal/curls/{EV}",
    "/api/session", "/api/users", f"/api/users/{USUARIO}",
    "/api/settings/sso", "/api/settings/defectdojo", "/api/settings/defectdojo/token",
    f"/api/evaluations/{EV}/defectdojo", "/api/settings/inteligencia", "/api/settings/inteligencia/refresh", "/api/settings/bases/actualizar", "/api/settings/almacenamiento", "/api/settings/almacenamiento/limpiar",
    "/api/v3/git-providers", "/api/v3/dashboard", "/api/v3/controls/sast/test", "/api/v3/controls/sast/command",
    "/api/v3/schedules", "/api/v3/schedule-pause", "/api/v3/schedule-resume", "/api/v3/schedule-delete",
    "/api/v3/repeat", "/api/v3/controls", "/api/v3/inspect-git", "/api/v3/inspect",
    f"/api/architectures/{CAT}", f"/api/architectures/{CAT}/reconcile", "/api/v3/production-branch",
    "/api/catalog/collections", "/api/catalog", "/api/curls/analizar", "/api/curls/ajustes",
    f"/api/objetos/{CAT}/curls", f"/api/objetos/{CAT}/curls/{CU}", f"/api/objetos/{CAT}/curls/{CU}/ejecutar",
    f"/api/objetos/{CAT}/curls/{CU}/borrar", f"/api/objetos/{CAT}/curls-plantilla",
    "/api/boveda", "/api/boveda/git-corp-ro/probar", "/api/opa/simular",
    "/api/v3/pipeline-token", "/api/v3/revise-technologies", "/api/v3/variant-preview", "/api/v3/variants",
    "/api/v3/profiles", "/api/v3/launch",
    "/api/evaluations", f"/api/evaluations/{EV}/cancel", f"/api/evaluations/{EV}/delete",
    f"/api/avisos/{EV}/visto", "/api/settings/avisos",
    f"/api/evaluations/{EV}/reports/tecnico/drafts", f"/api/reports/{INF}/submit", f"/api/reports/{INF}/review",
    f"/api/v3/users/{USUARIO}/scope",
    "/api/no-existe",
    "/api/session/password", "/api/session/mfa/setup", "/api/session/mfa/enable", "/api/session/mfa/disable",
    # Último: cierra la sesión de cada identidad.
    "/api/session/logout",
]

PATCH = ["/api/controles/reglas"]

MUESTRAS = [("GET", r) for r in GET] + [("POST", r) for r in POST] + [("PATCH", r) for r in PATCH]

RECHAZOS = {
    "Sesión requerida": "sesion",
    "Tu rol no permite esta acción": "rol",
    "Tu alcance de productos y colecciones no incluye este recurso": "alcance",
    "Solicitud de navegador no autorizada": "csrf",
    "Origen no autorizado": "origen",
    "Autorización interna inválida": "interna",
    "Token de CI inválido": "token_ci",
}

ROLES = ("lector", "analista", "revisor", "admin", "auditor")


class Cliente:
    def __init__(self, base: str, csrf: bool = True, autorizacion: str | None = None):
        self.base, self.csrf, self.autorizacion = base, csrf, autorizacion
        self.abridor = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))

    def pedir(self, metodo: str, ruta: str, cuerpo: dict | None = None) -> tuple[int, bytes]:
        cabeceras = {"X-OMEGA-CSRF": "1"} if self.csrf else {}
        if self.autorizacion:
            cabeceras["Authorization"] = self.autorizacion
        datos = None
        if metodo in ("POST", "PATCH"):
            datos = json.dumps(cuerpo or {}).encode()
            cabeceras["Content-Type"] = "application/json"
        pedido = urllib.request.Request(self.base + ruta, data=datos, method=metodo, headers=cabeceras)
        try:
            with self.abridor.open(pedido, timeout=30) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
        except urllib.error.URLError as e:
            return 0, str(e.reason).encode()
        except ConnectionError as e:
            return 0, type(e).__name__.encode()


def clase(codigo: int, cuerpo: bytes) -> str:
    if codigo in (401, 403):
        try:
            motivo = json.loads(cuerpo).get("error")
        except (ValueError, AttributeError):
            motivo = None
        if motivo in RECHAZOS:
            return RECHAZOS[motivo]
    if codigo == 0:
        return "sin respuesta"
    return f"atendida {codigo}"


def sacar_foto() -> dict[str, str]:
    from omega import alcance, api, auth, avisos, data, defectdojo, informes_guardados, inteligencia, oidc
    from omega.web import pipeline, schedules
    from auth_apoyo import aceptar_clave_inicial

    temporal = tempfile.TemporaryDirectory()
    raiz = Path(temporal.name)
    original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS, inteligencia.refresh_all)
    data.ROOT = raiz / "datos"
    clave = raiz / "admin-password"
    clave.write_text(CLAVE_ADMIN + "\n")
    auth.BOOTSTRAP_FILE = clave
    auth.ITERATIONS = 2_000
    inteligencia.refresh_all = lambda **_: {"actualizada": False}  # sin red en la foto
    servidor = None
    try:
        for modulo in (data, auth, informes_guardados, alcance, inteligencia, defectdojo, avisos, oidc, pipeline, schedules):
            modulo.initialize()
        aceptar_clave_inicial()
        servidor = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=servidor.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d" % servidor.server_address[1]
        admin = Cliente(base)
        assert admin.pedir("POST", "/api/session", {"username": "admin", "password": CLAVE_ADMIN})[0] == 200
        with data.connect() as con:
            for fila in (("inst-f", "institution", None, "I"), ("prod-f", "product", "inst-f", "P"),
                         ("comp-f", "component", "prod-f", "C"), ("repo-f", "repository", "comp-f", "R")):
                con.execute("INSERT INTO catalog_nodes(id,kind,parent_id,name,created) VALUES(?,?,?,?,?)",
                            (*fila, "2026-01-01"))
        identidades = {"anonimo": Cliente(base), "token_ci_invalido": Cliente(base, autorizacion="Bearer invalido")}
        cuentas = [(rol, rol) for rol in ROLES] + [("lector_acotado", "lector")]
        for nombre, rol in cuentas:
            usuario = nombre.replace("_", ".") + ".foto"
            clave_usuario = "clave-de-" + usuario + "-segura"
            codigo, cuerpo = admin.pedir("POST", "/api/users", {"username": usuario, "display": usuario,
                                                                "role": rol, "password": clave_usuario})
            assert codigo == 201, cuerpo
            if nombre == "lector_acotado":
                assert admin.pedir("POST", f"/api/v3/users/{usuario}/scope", {"nodes": ["prod-f"]})[0] == 200
            cliente = Cliente(base)
            assert cliente.pedir("POST", "/api/session", {"username": usuario, "password": clave_usuario})[0] == 200
            identidades[nombre] = cliente
        sin_csrf = Cliente(base, csrf=False)
        sin_csrf.abridor = identidades["admin"].abridor  # misma sesión de admin, sin la cabecera
        foto: dict[str, str] = {}
        for metodo, ruta in MUESTRAS:
            for nombre, cliente in identidades.items():
                foto[f"{metodo} {ruta} | {nombre}"] = clase(*cliente.pedir(metodo, ruta))
            if metodo in ("POST", "PATCH"):
                foto[f"{metodo} {ruta} | sin_csrf"] = clase(*sin_csrf.pedir(metodo, ruta))
        return foto
    finally:
        if servidor:
            servidor.shutdown()
            servidor.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS, inteligencia.refresh_all = original
        temporal.cleanup()


if __name__ == "__main__":
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        resultado = sacar_foto()
    if "--escribir" in sys.argv:
        FOTO.write_text(json.dumps(resultado, ensure_ascii=False, indent=1, sort_keys=True) + "\n")
        print("Foto escrita:", FOTO, len(resultado), "casos")
    else:
        print(json.dumps(resultado, ensure_ascii=False, indent=1, sort_keys=True))
