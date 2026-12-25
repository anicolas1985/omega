#!/usr/bin/env python3
"""Herramienta de desarrollo: propone esquemas de la API a partir de respuestas reales de un Core sembrado.

Levanta un Core en proceso con datos propios (OMEGA_DATA temporal, nada de producción), recorre las rutas
con un escenario de datos sembrados, junta las respuestas por (método, ruta, código) y escribe borradores
con los helpers de omega/esquemas_api.py. Los borradores NO son el esquema final: hay que revisarlos contra
el handler (campos opcionales, enums, límites, descripciones) y confirmar la clase `x-omega-datos`.

Uso (desde la raíz del repo, con TMPDIR en una carpeta escribible):
    python3 ops/omega/inferir_esquemas.py                 # borradores por stdout
    python3 ops/omega/inferir_esquemas.py --solo /api/v3  # solo las rutas que empiezan así
    python3 ops/omega/inferir_esquemas.py --json          # observaciones crudas

El escenario (`recorrer`) también lo usa tests/test_esquemas_api.py para validar las respuestas reales
contra los esquemas declarados. Solo biblioteca estándar.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import http.client
import io
import json
import re
import sys
import tempfile
import threading
import zipfile
from collections import defaultdict
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

RAIZ = Path(__file__).resolve().parents[2]
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

CLAVE_ADMIN = "clave-inicial-de-prueba-2026"


# --------------------------------------------------------------------------- cliente HTTP sin redirecciones

class Cliente:
    """Cliente mínimo: guarda la cookie de sesión y no sigue redirecciones."""

    def __init__(self, base: str):
        self.host, self.puerto = base.removeprefix("http://").split(":")
        self.cookie = ""

    def pedir(self, metodo, ruta, cuerpo=None, *, crudo=None, tipo="application/json", autorizacion=None,
              csrf=True, cookie_extra=""):
        cabeceras = {}
        if csrf:
            cabeceras["X-OMEGA-CSRF"] = "1"
        carga = crudo
        if cuerpo is not None:
            carga = json.dumps(cuerpo).encode()
        if carga is not None:
            cabeceras["Content-Type"] = tipo
        galletas = "; ".join(c for c in (self.cookie, cookie_extra) if c)
        if galletas:
            cabeceras["Cookie"] = galletas
        if autorizacion:
            cabeceras["Authorization"] = autorizacion
        con = http.client.HTTPConnection(self.host, int(self.puerto), timeout=30)
        try:
            con.request(metodo, ruta, body=carga, headers=cabeceras)
            resp = con.getresponse()
            contenido = resp.read()
            cookie = resp.getheader("Set-Cookie") or ""
            if cookie.startswith("omega_sesion=") and "Max-Age=0" not in cookie:
                self.cookie = cookie.split(";")[0]
            return Respuesta(resp.status, resp.getheader("Content-Type") or "", contenido, dict(resp.getheaders()))
        finally:
            con.close()


class Respuesta:
    def __init__(self, codigo, tipo, contenido, cabeceras):
        self.codigo, self.tipo, self.contenido, self.cabeceras = codigo, tipo, contenido, cabeceras

    @property
    def json(self):
        return json.loads(self.contenido) if "json" in self.tipo else None


# --------------------------------------------------------------------------- Core sembrado

class CoreSembrado:
    """Core HTTP en proceso con datos propios. Úsese como administrador de contexto."""

    def __init__(self, directorio: str | None = None):
        self.directorio = directorio

    def __enter__(self):
        from omega import api, auth, data, informes_guardados
        self.temp = tempfile.TemporaryDirectory(dir=self.directorio)
        raiz = Path(self.temp.name)
        self.original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS)
        data.ROOT = raiz / "datos"
        secreto = raiz / "admin-password"
        secreto.write_text(CLAVE_ADMIN + "\n")
        auth.BOOTSTRAP_FILE = secreto
        auth.ITERATIONS = 2_000  # costo reducido solo en pruebas y herramientas
        data.initialize()
        auth.initialize()
        with data.connect() as con:
            con.execute("UPDATE users SET must_change=0 WHERE username='admin'")
        informes_guardados.initialize()
        from omega import alcance, avisos, defectdojo, inteligencia, oidc
        from omega.web import pipeline, schedules
        for modulo in (alcance, inteligencia, defectdojo, avisos, oidc, pipeline, schedules):  # Igual que api.main().
            modulo.initialize()
        self.servidor = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=self.servidor.serve_forever, daemon=True).start()
        self.base = "http://127.0.0.1:%d" % self.servidor.server_address[1]
        return self

    def __exit__(self, *_):
        from omega import auth, data
        self.servidor.shutdown()
        self.servidor.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = self.original
        self.temp.cleanup()


class DojoFalso:
    """Opener que responde como DefectDojo sin salir a la red."""

    def open(self, pedido, timeout=None):
        return io.BytesIO(json.dumps({"test": 7}).encode())


class ProveedorFalso:
    """Opener que responde como GitHub (commit y ZIP) sin salir a la red."""

    def open(self, pedido, timeout=None):
        if "/commits/" in pedido.full_url:
            return io.BytesIO(json.dumps({"sha": "a" * 40}).encode())
        return io.BytesIO(zip_de_prueba())


def zip_de_prueba() -> bytes:
    memoria = io.BytesIO()
    with zipfile.ZipFile(memoria, "w") as z:
        z.writestr("app/config.py", "TOKEN = 'valor-de-prueba'\n")
        z.writestr("app/main.py", "print('hola')\n")
        z.writestr("Dockerfile", "FROM busybox:1.36\n")
        z.writestr("package.json", '{"name": "demo", "version": "1.0.0"}\n')
    return memoria.getvalue()


# --------------------------------------------------------------------------- escenario

def recorrer(base: str, registrar) -> None:
    """Recorre las rutas con datos sembrados. `registrar(metodo, plantilla, entrada, respuesta)` se llama por cada
    pedido; `entrada` es {"cuerpo": ..., "consulta": {...}} y `respuesta` una `Respuesta`."""
    import shlex
    from omega import auth, control_commands, data, informes_guardados

    def comando(valor):
        return shlex.join(control_commands.command("semgrep", ["sast"], valor))

    def uno(cliente, metodo, plantilla, ruta=None, cuerpo=None, consulta=None, **extra):
        destino = ruta or plantilla
        if consulta:
            destino += "?" + "&".join(f"{k}={v}" for k, v in consulta.items())
        resp = cliente.pedir(metodo, destino, cuerpo, **extra)
        registrar(metodo, plantilla, {"cuerpo": cuerpo, "consulta": consulta or {}}, resp)
        return resp

    anonimo = Cliente(base)
    admin = Cliente(base)
    # Públicas.
    uno(anonimo, "GET", "/salud")
    uno(anonimo, "GET", "/api/version")
    uno(anonimo, "GET", "/api/oidc/status")
    uno(anonimo, "GET", "/api/oidc/login")
    uno(anonimo, "GET", "/api/oidc/callback", consulta={"state": "x", "code": "y"})
    uno(anonimo, "GET", "/api/session")
    uno(anonimo, "POST", "/api/session", cuerpo={"username": "admin", "password": "incorrecta-incorrecta"})
    uno(admin, "POST", "/api/session", cuerpo={"username": "admin", "password": CLAVE_ADMIN})
    uno(admin, "GET", "/api/session")

    # Usuarios y roles.
    roles = {"ana.lista": "analista", "rev.sae": "revisor", "lec.tor": "lector", "audi.tor": "auditor"}
    clientes = {}
    for nombre, rol in roles.items():
        uno(admin, "POST", "/api/users", cuerpo={"username": nombre, "display": nombre.title(), "role": rol,
                                                 "password": "clave-de-" + nombre + "-segura"})
        clientes[nombre] = Cliente(base)
        clientes[nombre].pedir("POST", "/api/session", {"username": nombre, "password": "clave-de-" + nombre + "-segura"})
    uno(admin, "POST", "/api/users", cuerpo={"username": "ana.lista", "display": "x", "role": "analista",
                                             "password": "otra-clave-larga-1"})
    uno(admin, "GET", "/api/users")
    uno(admin, "POST", "/api/users/{usuario}", "/api/users/rev.sae", {"role": "revisor", "active": True})
    uno(admin, "POST", "/api/users/{usuario}", "/api/users/inexistente.x", {"role": "lector"})
    uno(admin, "GET", "/api/audit")

    # Cuenta propia: contraseña y segundo factor.
    propio = Cliente(base)
    propio.pedir("POST", "/api/session", {"username": "ana.lista", "password": "clave-de-ana.lista-segura"})
    uno(propio, "POST", "/api/session/password", cuerpo={"current_password": "clave-de-ana.lista-segura",
                                                         "new_password": "clave-nueva-de-ana-segura"})
    uno(propio, "POST", "/api/session/password", cuerpo={"current_password": "mala", "new_password": "otra"})
    configuracion = uno(propio, "POST", "/api/session/mfa/setup", cuerpo={})
    secreto = base64.b32decode(configuracion.json["secret"])
    contador = int(__import__("time").time() // auth.TOTP_PASO)
    codigo = auth.hotp(secreto, contador)
    uno(propio, "POST", "/api/session/mfa/enable", cuerpo={"code": "000000"})
    activada = uno(propio, "POST", "/api/session/mfa/enable", cuerpo={"code": codigo})
    uno(propio, "POST", "/api/session/mfa/setup", cuerpo={})
    # Ingreso con segundo factor pendiente.
    otro = Cliente(base)
    uno(otro, "POST", "/api/session", cuerpo={"username": "ana.lista", "password": "clave-nueva-de-ana-segura"})
    uno(propio, "POST", "/api/session/mfa/disable", cuerpo={"password": "clave-nueva-de-ana-segura",
                                                            "code": activada.json["recovery_codes"][0]})
    uno(propio, "POST", "/api/session/mfa/disable", cuerpo={"password": "mala", "code": "1"})
    uno(propio, "POST", "/api/session/logout", cuerpo={})

    # Catálogo.
    inst = uno(admin, "POST", "/api/catalog", cuerpo={"kind": "institution", "name": "Institucion Demo"}).json["node"]
    prod = uno(admin, "POST", "/api/catalog", cuerpo={"kind": "product", "name": "Producto Demo", "parent_id": inst["id"]}).json["node"]
    comp = uno(admin, "POST", "/api/catalog", cuerpo={"kind": "component", "name": "Componente Demo", "parent_id": prod["id"]}).json["node"]
    repo = uno(admin, "POST", "/api/catalog", cuerpo={"kind": "repository", "name": "repo-demo", "parent_id": comp["id"]}).json["node"]
    uno(admin, "POST", "/api/catalog", cuerpo={"kind": "producto", "name": "x"})
    uno(admin, "POST", "/api/catalog/collections", cuerpo={"name": "Coleccion Demo", "component": comp["id"],
                                                           "repositories": ["repo-demo", "repo-dos"]})
    uno(admin, "POST", "/api/v3/production-branch", cuerpo={"repo": repo["id"], "branch": "main"})
    uno(admin, "GET", "/api/catalog")
    uno(admin, "POST", "/api/v3/users/{usuario}/scope", "/api/v3/users/lec.tor/scope", {"nodes": [prod["id"]]})
    uno(admin, "POST", "/api/v3/users/{usuario}/scope", "/api/v3/users/ana.lista/scope", {"nodes": []})

    # Fuente y evaluaciones.
    cargada = uno(admin, "POST", "/api/v3/inspect", crudo=zip_de_prueba(), tipo="application/zip")
    uno(admin, "POST", "/api/v3/inspect", crudo=b"no es un zip", tipo="application/zip")
    entrada_id = cargada.json["input_id"] if cargada.codigo == 201 else "demo"
    uno(admin, "POST", "/api/v3/revise-technologies", cuerpo={"input_id": entrada_id, "lenguajes": ["python"], "tecnologias": ["docker"], "marcos_iac": ["dockerfile"]})
    with patch("omega.web.git_source.build_opener", return_value=ProveedorFalso()), \
            patch("omega.web.git_source.credencial_git", return_value=("git-corp-ro", "")):
        uno(admin, "POST", "/api/v3/inspect-git", cuerpo={"provider": "github", "project": "grupo/repo", "branch": "main",
                                                          "secret_alias": "git-corp-ro"})
    uno(admin, "POST", "/api/v3/inspect-git", cuerpo={"provider": "otro"})

    alta = uno(admin, "POST", "/api/evaluations", cuerpo={"input_id": entrada_id, "priority": "alta",
                                                          "repository_id": repo["id"], "source_name": "repo-demo.zip",
                                                          "branch": "main"})
    uno(admin, "POST", "/api/evaluations", cuerpo={"input_id": "src-inexistente", "priority": "alta"})
    eid = alta.json["id"]
    data.store_result(eid, "semgrep", json.dumps({"version": "2.1.0", "runs": [{"results": [
        {"ruleId": "omega.secreto", "level": "error", "message": {"text": "Clave en código"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/config.py"},
                                             "region": {"startLine": 1}}}]}]}]}).encode())
    data.store_result(eid, "checkov", json.dumps({"engine": "checkov", "schema": 1, "frameworks": ["dockerfile"], "findings": [
        {"rule": "fixture", "message": "Caso de prueba", "severity": "alta", "path": "Dockerfile", "line": 1,
         "framework": "dockerfile"}]}).encode())
    data.set_state(eid, "partial", "semgrep: succeeded, cdxgen: failed")
    informes_guardados.initialize()

    uno(admin, "GET", "/api/evaluations")
    uno(admin, "GET", "/api/evaluations", consulta={"repository": repo["id"]})
    uno(admin, "GET", "/api/evaluations", consulta={"repository": "mal"})
    uno(admin, "GET", "/api/v3/evaluations")
    ruta_ev = "/api/evaluations/" + eid
    uno(admin, "GET", "/api/evaluations/{evaluacion}", ruta_ev)
    uno(admin, "GET", "/api/evaluations/{evaluacion}", "/api/evaluations/ev-" + "0" * 20)
    uno(admin, "GET", "/api/evaluations/{evaluacion}/runtime-contract", ruta_ev + "/runtime-contract")
    uno(admin, "GET", "/api/evaluations/{evaluacion}/runtime-contract", "/api/evaluations/ev-" + "0" * 20 + "/runtime-contract")
    uno(admin, "GET", "/api/evaluations/{evaluacion}/normalized", ruta_ev + "/normalized")
    uno(admin, "GET", "/api/evaluations/{evaluacion}/normalized", "/api/evaluations/ev-" + "0" * 20 + "/normalized")
    for informe in ("ejecutivo", "tecnico", "remediacion"):
        uno(admin, "GET", "/api/evaluations/{evaluacion}/reports/{informe}", f"{ruta_ev}/reports/{informe}",
            consulta={"format": "json"})
    uno(admin, "GET", "/api/evaluations/{evaluacion}/reports/{informe}", f"{ruta_ev}/reports/tecnico",
        consulta={"format": "html"})
    uno(admin, "GET", "/api/evaluations/{evaluacion}/reports/{informe}", f"{ruta_ev}/reports/tecnico",
        consulta={"format": "pdf"})
    # Aprobación con cuatro ojos: el analista prepara y envía, el revisor decide y publica.
    # Sesiones nuevas: el cambio de rol y el de contraseña de arriba cerraron las anteriores.
    analista, revisor = Cliente(base), Cliente(base)
    analista.pedir("POST", "/api/session", {"username": "ana.lista", "password": "clave-nueva-de-ana-segura"})
    revisor.pedir("POST", "/api/session", {"username": "rev.sae", "password": "clave-de-rev.sae-segura"})
    borrador = uno(analista, "POST", "/api/evaluations/{evaluacion}/reports/{informe}/drafts", f"{ruta_ev}/reports/tecnico/drafts")
    uno(analista, "POST", "/api/evaluations/{evaluacion}/reports/{informe}/drafts", "/api/evaluations/ev-" + "0" * 20 + "/reports/tecnico/drafts")
    assert borrador.codigo == 201, borrador.contenido[:300]
    ruta_inf = "/api/reports/" + borrador.json["id"]
    uno(analista, "POST", "/api/reports/{version}/{accion}", ruta_inf + "/submit")
    uno(analista, "POST", "/api/reports/{version}/{accion}", ruta_inf + "/submit")
    uno(revisor, "POST", "/api/reports/{version}/{accion}", ruta_inf + "/review",
        cuerpo={"decision": "aprobar", "justification": "Se acepta sin SBOM: cdxgen falló en esta corrida."})
    uno(revisor, "POST", "/api/reports/{version}/{accion}", ruta_inf + "/publish")
    uno(revisor, "GET", "/api/reports", consulta={"evaluation": eid})
    uno(revisor, "GET", "/api/reports", consulta={"state": "otro"})
    uno(revisor, "GET", "/api/reports/{version}", ruta_inf)
    uno(revisor, "GET", "/api/evaluations/{evaluacion}/report-versions", ruta_ev + "/report-versions")
    uno(revisor, "GET", "/api/reports/{version}", "/api/reports/inf-" + "0" * 20)
    uno(revisor, "GET", "/api/reports/{version}/{formato}", ruta_inf + "/html")
    # Avisos de hallazgos críticos: el escenario no siembra un crítico real (eso lo cubre test_avisos), así que el
    # aviso se registra directo sobre la evaluación sembrada.
    with data.connect() as con:
        con.execute("INSERT INTO avisos_criticos(evaluation_id,created,criticos,nuevos,prioridades) VALUES(?,?,1,1,?)",
                    (eid, data.now(), json.dumps({"P0": 0, "P1": 1, "critica": 0})))
    uno(analista, "GET", "/api/avisos")
    uno(analista, "POST", "/api/avisos/{evaluacion}/visto", f"/api/avisos/{eid}/visto")
    uno(admin, "GET", "/api/settings/avisos")
    uno(admin, "POST", "/api/settings/avisos", cuerpo={"webhook": "https://hooks.ejemplo.test/servicio/token-123"})
    uno(admin, "POST", "/api/settings/avisos", cuerpo={"webhook": "http://sin-tls.ejemplo.test/x"})
    uno(admin, "POST", "/api/settings/avisos", cuerpo={"webhook": ""})
    uno(admin, "GET", "/api/evaluations/{evaluacion}/artifacts/{motor}", f"{ruta_ev}/artifacts/semgrep")
    uno(admin, "GET", "/api/evaluations/{evaluacion}/artifacts/{motor}", f"{ruta_ev}/artifacts/trivy")
    uno(admin, "GET", "/api/evaluations/{evaluacion}/gate", ruta_ev + "/gate")
    uno(admin, "GET", "/api/evaluations/{evaluacion}/gate", "/api/evaluations/ev-" + "0" * 20 + "/gate")
    token = uno(admin, "POST", "/api/v3/pipeline-token", cuerpo={"repository": repo["id"], "action": "rotate"})
    uno(Cliente(base), "GET", "/api/evaluations/{evaluacion}/gate", ruta_ev + "/gate",
        autorizacion="Bearer " + (token.json["token"] or ""))
    uno(admin, "POST", "/api/v3/pipeline-token", cuerpo={"repository": repo["id"], "action": "revoke"})
    uno(admin, "POST", "/api/v3/pipeline-token", cuerpo={"repository": "x", "action": "rotate"})
    uno(admin, "GET", "/api/v3/pipeline")

    # DefectDojo, DAST y ajustes.
    uno(admin, "GET", "/api/settings/defectdojo")
    uno(admin, "POST", "/api/settings/defectdojo", cuerpo={"mode": "supervisado", "url": "https://dojo.ejemplo.test",
                                                            "product_type": "Aplicaciones", "verify_tls": True})
    uno(admin, "POST", "/api/settings/defectdojo", cuerpo={"mode": "no"})
    uno(admin, "POST", "/api/settings/defectdojo/token", cuerpo={"token": "valor-de-prueba-largo-123456"})
    uno(admin, "GET", "/api/boveda", consulta={"source_type": "github"})
    uno(admin, "GET", "/api/admin/imagenes")
    uno(admin, "GET", "/api/admin/promocion")
    with patch("omega.promocion.listar", return_value=[]), patch("omega.promocion._pedido", return_value={
            "number": 1, "title": "pass to main", "html_url": "https://github.com/o/r/pull/1", "draft": False,
            "created_at": "2026-12-20T00:00:00Z", "user": {"login": "x"}}), patch("omega.auth.audit"):
        uno(admin, "POST", "/api/admin/promocion", cuerpo={})
    uno(admin, "POST", "/api/admin/promocion", cuerpo={})
    uno(admin, "POST", "/api/opa/simular", cuerpo={"url": "https://127.0.0.1/x", "headers": [{"name": "Authorization", "value": "abc"}], "timeout_s": 30})
    with patch("omega.secretos.escribir"):  # Sin Kubernetes: el Secret no se escribe.
        uno(admin, "POST", "/api/settings/defectdojo/token", cuerpo={"token": "valor-de-prueba-largo-123456"})
        uno(admin, "POST", "/api/settings/defectdojo/token", cuerpo={"quitar": True})
    uno(admin, "GET", "/api/evaluations/{evaluacion}/defectdojo", ruta_ev + "/defectdojo")
    uno(admin, "POST", "/api/evaluations/{evaluacion}/defectdojo", ruta_ev + "/defectdojo", {})
    # Con DefectDojo configurado (token en un archivo propio y un destino que responde sin salir a la red).
    ficheros = data.ROOT / "token-dojo"
    ficheros.write_text("valor-de-prueba\n")
    with patch("omega.defectdojo.TOKEN_FILE", ficheros), patch("omega.defectdojo.destinos.opener", return_value=DojoFalso()):
        uno(admin, "GET", "/api/settings/defectdojo")
        uno(admin, "POST", "/api/evaluations/{evaluacion}/defectdojo", ruta_ev + "/defectdojo", {})
        uno(admin, "GET", "/api/evaluations/{evaluacion}/defectdojo", ruta_ev + "/defectdojo")
    uno(admin, "GET", "/api/evaluations/{evaluacion}/defectdojo/resumen", ruta_ev + "/defectdojo/resumen")
    uno(admin, "POST", "/api/evaluations/{evaluacion}/dast", ruta_ev + "/dast", {
        "origen": "motor", "resultados": [{"hallazgo": "H1", "estado": "inconcluso", "motivo": "Faltan datos"}]})
    uno(admin, "POST", "/api/evaluations/{evaluacion}/dast", ruta_ev + "/dast", {"resultados": [{}]})
    uno(admin, "GET", "/api/evaluations/{evaluacion}/dast", ruta_ev + "/dast")
    uno(admin, "GET", "/api/settings/sso")
    uno(admin, "POST", "/api/settings/sso", cuerpo={"enabled": False, "tenant": "", "client_id": "",
                                                    "redirect_base": "http://localhost:8085"})
    uno(admin, "POST", "/api/settings/sso", cuerpo={"tenant": "no-es-guid"})
    uno(admin, "GET", "/api/settings/almacenamiento")
    uno(admin, "POST", "/api/settings/almacenamiento", cuerpo={"dias": 30})
    uno(admin, "POST", "/api/settings/almacenamiento", cuerpo={"dias": -1})
    uno(admin, "POST", "/api/settings/almacenamiento/limpiar", cuerpo={})
    uno(admin, "POST", "/api/settings/almacenamiento/limpiar", cuerpo={"ejecutar": True})
    uno(admin, "GET", "/api/settings/bases")
    uno(admin, "POST", "/api/settings/bases/actualizar", cuerpo={"motor": "grype"})
    uno(admin, "POST", "/api/settings/bases/actualizar", cuerpo={"motor": "otro"})
    uno(admin, "GET", "/api/settings/bases")
    from omega import inteligencia
    uno(admin, "GET", "/api/settings/inteligencia")
    inteligencia._record("kev", True, "catalogo de prueba", 3)
    inteligencia._record("epss", False, "OSError: sin red")
    uno(admin, "GET", "/api/settings/inteligencia")
    uno(admin, "POST", "/api/settings/inteligencia", cuerpo={"enabled": False})
    uno(admin, "POST", "/api/settings/inteligencia", cuerpo={"enabled": "si"})
    uno(admin, "POST", "/api/settings/inteligencia/refresh", cuerpo={})  # Desactivada: no sale a la red.
    uno(admin, "GET", "/api/v3/git-providers")
    uno(admin, "POST", "/api/v3/git-providers", cuerpo={"providers": ["github", "gitlab"]})
    uno(admin, "POST", "/api/v3/git-providers", cuerpo={"providers": ["otro"]})

    # Pantallas de v3.
    uno(admin, "GET", "/api/v3/variants")
    with data.connect() as con:
        con.execute("INSERT INTO coverage_backlog VALUES(?,?,?)", (eid, "SAST", "Lenguaje sin identificar"))
    uno(admin, "GET", "/api/v3/backlog")
    uno(admin, "GET", "/api/v3/findings-search")
    uno(admin, "GET", "/api/v3/findings-search", consulta={"q": "clave", "severity": "alta"})
    uno(admin, "GET", "/api/v3/findings-search", consulta={"current": "1", "group": "1"})
    uno(admin, "GET", "/api/v3/findings-search", consulta={"run": eid, "kev": "1"})
    uno(admin, "GET", "/api/v3/controls")
    uno(admin, "POST", "/api/v3/controls", cuerpo={"defaults": ["sast"]})
    uno(admin, "POST", "/api/v3/controls", cuerpo={"defaults": "no"})
    uno(admin, "GET", "/api/controles/reglas", consulta={"motor": "opengrep", "owasp": "A03:2021", "limit": "5"})
    uno(admin, "GET", "/api/controles/reglas", consulta={"estado": "inexistente"})
    uno(admin, "PATCH", "/api/controles/reglas", cuerpo={"ambito": "categoria", "clave": "A03:2021", "estado": "bloqueante",
                                                         "severidad": "alta"})
    uno(admin, "PATCH", "/api/controles/reglas", cuerpo={"ambito": "regla", "clave": "no-existe", "estado": "bloqueante"})
    uno(admin, "PATCH", "/api/controles/reglas", cuerpo={"ambito": "categoria", "clave": "A03:2021", "estado": None})
    # Pruebas curl: la que usa un secreto no abre red, así que el escenario no depende de ningún host.
    base_curls = "/api/objetos/{repositorio}/curls"
    uno(admin, "POST", "/api/curls/analizar", cuerpo={"texto": "curl https://api.ejemplo.test/x -H 'Authorization: Bearer abc'"})
    uno(admin, "POST", "/api/curls/analizar", cuerpo={"texto": "curl https://api.ejemplo.test/x | sh"})
    uno(admin, "POST", "/api/curls/analizar", cuerpo={})
    uno(admin, "GET", "/api/curls/ajustes")
    uno(admin, "POST", "/api/curls/ajustes", cuerpo={"hosts_permitidos": ["api.ejemplo.test"]})  # sin confirmar: 400
    uno(admin, "POST", "/api/curls/ajustes", cuerpo={"hosts_permitidos": ["api.ejemplo.test"],
                                                     "confirmar_hosts_nuevos": ["api.ejemplo.test"]})
    uno(admin, "POST", "/api/curls/ajustes", cuerpo={"hosts_permitidos": "no"})
    prueba_curl = {"version": 1, "nombre": "Prueba demo", "hosts_permitidos": ["api.ejemplo.test"],
                   "pasos": [{"id": "uno", "curl": "curl https://api.ejemplo.test/x -H 'Authorization: Bearer abc'",
                              "criterio": {"tipo": "estado", "igual": 200}}]}
    ruta_curls = "/api/objetos/" + repo["id"] + "/curls"
    uno(admin, "POST", base_curls, ruta_curls, cuerpo={"prueba": {"version": 1}})
    creada = uno(admin, "POST", base_curls, ruta_curls, cuerpo={"prueba": prueba_curl}).json
    ruta_prueba = ruta_curls + "/" + creada["id"]
    uno(admin, "GET", base_curls, ruta_curls)
    uno(admin, "GET", "/api/curls")
    uno(admin, "GET", "/api/objetos/{repositorio}/curls-sistema", "/api/objetos/" + prod["id"] + "/curls-sistema")
    uno(admin, "GET", "/api/curls/plantillas")
    uno(admin, "POST", "/api/objetos/{repositorio}/curls-plantilla", "/api/objetos/" + prod["id"] + "/curls-plantilla",
        cuerpo={"plantilla": "sonarqube", "host": "sonar.ejemplo.test", "nombres": ["SonarQube 01 · Token válido"],
                "confirmar_hosts_nuevos": ["sonar.ejemplo.test"]})
    uno(admin, "POST", "/api/objetos/{repositorio}/curls-plantilla", "/api/objetos/" + prod["id"] + "/curls-plantilla",
        cuerpo={"plantilla": "no-existe", "host": "sonar.ejemplo.test"})
    uno(admin, "GET", base_curls + "/{prueba}", ruta_prueba)
    uno(admin, "POST", base_curls + "/{prueba}", ruta_prueba, cuerpo={"prueba": {**prueba_curl, "nombre": "Prueba demo 2"}})
    uno(admin, "POST", base_curls + "/{prueba}/ejecutar", ruta_prueba + "/ejecutar", cuerpo={})
    uno(admin, "POST", base_curls + "/{prueba}/borrar", ruta_prueba + "/borrar", cuerpo={})
    uno(admin, "GET", base_curls + "/{prueba}", ruta_prueba)
    uno(admin, "GET", "/api/v3/overview")
    uno(admin, "GET", "/api/v3/overview", consulta={"days": "7", "scope": prod["id"]})
    uno(admin, "GET", "/api/v3/overview", consulta={"days": "5"})
    uno(admin, "POST", "/api/v3/dashboard", cuerpo={"scope": prod["id"], "from": "2020-01-01"})
    uno(admin, "POST", "/api/v3/dashboard", cuerpo={"scope": "selected", "ids": [eid]})
    uno(admin, "POST", "/api/v3/dashboard", cuerpo={"ids": "x"})
    uno(admin, "POST", "/api/v3/variant-preview", cuerpo={"template": "sast", "parameter": ""})
    uno(admin, "POST", "/api/v3/variant-preview", cuerpo={"template": "no-existe"})
    uno(admin, "POST", "/api/v3/variants", cuerpo={"template": "sast", "name": "Variante demo",
                                                              "parameter": "", "included": True, "blocking": False,
                                                              "active": True})
    uno(admin, "POST", "/api/v3/variants", cuerpo={"template": "checkov"})
    uno(admin, "POST", "/api/v3/profiles", cuerpo={"name": "Perfil demo", "description": "demo",
                                                            "selection": {"sast": None}})
    uno(admin, "POST", "/api/v3/profiles", cuerpo={"name": "x", "selection": {}})
    uno(admin, "POST", "/api/v3/launch", cuerpo={"input_id": entrada_id, "selection": {"sast": None},
                                                           "repository_id": repo["id"], "source_name": "repo-demo.zip",
                                                           "branch": "main", "priority": "normal"})
    uno(admin, "POST", "/api/v3/launch", cuerpo={"input_id": entrada_id, "selection": {}})
    uno(admin, "POST", "/api/v3/controls/{control}/test", "/api/v3/controls/sast/test", {"command": comando("")})
    uno(admin, "POST", "/api/v3/controls/{control}/command", "/api/v3/controls/sast/command", {"command": comando("2"), "previous": comando("")})
    uno(admin, "POST", "/api/v3/controls/{control}/command", "/api/v3/controls/sast/command",
        {"command": comando("2"), "previous": "otro"})

    # Programaciones.
    futuro = "2099-01-01T12:00:00-03:00"
    sid = uno(admin, "POST", "/api/v3/schedules", cuerpo={
        "due": futuro, "cadence": "weekly", "priority": "normal", "input_id": entrada_id, "checks": ["sast"],
        "source_policy": "snapshot", "control_policy": "current", "source_name": "repo-demo.zip", "branch": "main",
        "repository_id": repo["id"]})
    uno(admin, "POST", "/api/v3/schedules", cuerpo={"due": "ayer", "cadence": "weekly"})
    if sid.codigo == 200:
        uno(admin, "POST", "/api/v3/schedules", cuerpo={"id": sid.json["id"], "version": 1, "scope": "series", "due": futuro,
                                                        "cadence": "daily", "priority": "alta"})
    listado = uno(admin, "GET", "/api/v3/schedules")
    if sid.codigo == 200:
        version = next(s["version"] for s in listado.json["items"] if s["id"] == sid.json["id"])
        uno(admin, "POST", "/api/v3/schedule-pause", cuerpo={"id": sid.json["id"], "version": version})
        uno(admin, "POST", "/api/v3/schedule-pause", cuerpo={"id": "no", "version": 1})
        uno(admin, "POST", "/api/v3/schedule-resume", cuerpo={"id": sid.json["id"], "version": version + 1})
        uno(admin, "POST", "/api/v3/schedule-delete", cuerpo={"id": sid.json["id"], "version": version + 2})
    uno(admin, "POST", "/api/v3/repeat", cuerpo={"id": eid, "policy": "snapshot"})
    uno(admin, "POST", "/api/v3/repeat", cuerpo={"id": eid, "policy": "missing"})
    uno(admin, "POST", "/api/v3/repeat", cuerpo={"id": "no", "policy": "x"})

    # Arquitectura.
    uno(admin, "GET", "/api/architectures/{repositorio}", "/api/architectures/" + repo["id"])
    uno(admin, "GET", "/api/architectures/{repositorio}", "/api/architectures/cat-" + "0" * 20)
    uno(admin, "POST", "/api/architectures/{repositorio}/reconcile", "/api/architectures/" + repo["id"] + "/reconcile",
        {"evaluation_id": eid, "preview": True})
    uno(admin, "POST", "/api/architectures/{repositorio}/reconcile", "/api/architectures/" + repo["id"] + "/reconcile",
        {"evaluation_id": eid})
    arq = uno(admin, "GET", "/api/architectures/{repositorio}", "/api/architectures/" + repo["id"])
    if arq.codigo == 200:
        nodo_a, nodo_b = "n-" + "a" * 16, "n-" + "b" * 16
        nuevos = [{"id": nodo_a, "name": "Servicio A", "kind": "service", "x": 10, "y": 10, "estado": "inferido",
                   "evidence": [eid], "zone": "interna", "note": "nota"},
                  {"id": nodo_b, "name": "Base B", "kind": "database", "x": 200, "y": 40}]
        relacion = {"id": "e-" + "1" * 16, "source": nodo_a, "target": nodo_b, "kind": "almacena"}
        uno(admin, "POST", "/api/architectures/{repositorio}", "/api/architectures/" + repo["id"],
            {**arq.json, "nodes": arq.json["nodes"] + nuevos, "edges": [relacion]})
        uno(admin, "GET", "/api/architectures/{repositorio}", "/api/architectures/" + repo["id"])
        uno(admin, "POST", "/api/architectures/{repositorio}", "/api/architectures/" + repo["id"],
            {**arq.json, "revision": 999})
        uno(admin, "POST", "/api/architectures/{repositorio}/reconcile", "/api/architectures/" + repo["id"] + "/reconcile",
            {"evaluation_id": eid, "revision": 0})
    for vista in ("architecture", "diagrams"):
        uno(admin, "GET", "/api/v3/repositories/{repositorio}/{vista}", f"/api/v3/repositories/{repo['id']}/{vista}")
    uno(admin, "GET", "/api/v3/repositories/{repositorio}/{vista}", f"/api/v3/repositories/{repo['id']}/architecture",
        consulta={"evaluation": eid})

    # Rutas internas de los Jobs.
    with data.connect() as con:
        credencial = con.execute("SELECT token FROM evaluations WHERE id=?", (eid,)).fetchone()[0]
    alta2 = uno(admin, "POST", "/api/evaluations", cuerpo={"input_id": entrada_id, "priority": "normal"})
    eid2 = alta2.json["id"]
    data.store_result(eid2, "cdxgen", json.dumps({"bomFormat": "CycloneDX", "components": []}).encode())
    data.set_state(eid2, "running", "")
    with data.connect() as con:
        credencial = con.execute("SELECT token FROM evaluations WHERE id=?", (eid2,)).fetchone()[0]
    puente = Cliente(base)
    autor = "Bearer " + credencial
    uno(puente, "GET", "/internal/input/{evaluacion}", "/internal/input/" + eid2, autorizacion=autor)
    uno(puente, "GET", "/internal/input/{evaluacion}", "/internal/input/" + eid2, autorizacion="Bearer mala")
    uno(puente, "GET", "/internal/artifact/{evaluacion}/{motor}", f"/internal/artifact/{eid2}/cdxgen", autorizacion=autor)
    uno(puente, "POST", "/internal/result/{evaluacion}/{motor}", f"/internal/result/{eid2}/semgrep",
        crudo=json.dumps({"version": "2.1.0", "runs": []}).encode(), tipo="application/octet-stream",
        autorizacion=autor, csrf=False)
    uno(puente, "POST", "/internal/result/{evaluacion}/{motor}", f"/internal/result/{eid2}/semgrep",
        crudo=b"[]", tipo="application/octet-stream", autorizacion=autor, csrf=False)
    uno(puente, "POST", "/internal/curls/{evaluacion}", "/internal/curls/" + eid2, autorizacion=autor, csrf=False)
    uno(puente, "POST", "/internal/curls/{evaluacion}", "/internal/curls/" + eid2, autorizacion="Bearer mala", csrf=False)
    data.set_state(eid2, "succeeded", "")

    uno(admin, "GET", "/api/evaluations")
    uno(admin, "GET", "/api/evaluations/{evaluacion}/curls", f"/api/evaluations/{eid2}/curls")
    uno(admin, "GET", "/api/evaluations/{evaluacion}", f"/api/evaluations/{eid2}")
    uno(admin, "GET", "/api/evaluations/{evaluacion}/normalized", f"/api/evaluations/{eid2}/normalized")
    uno(admin, "GET", "/api/evaluations/{evaluacion}/runtime-contract", f"/api/evaluations/{eid2}/runtime-contract")
    uno(admin, "GET", "/api/evaluations/{evaluacion}/gate", f"/api/evaluations/{eid2}/gate")
    uno(admin, "GET", "/api/evaluations/{evaluacion}/opa", f"/api/evaluations/{eid2}/opa", consulta={"fail_on": "alta"})
    uno(admin, "GET", "/api/evaluations/{evaluacion}/opa", "/api/evaluations/ev-" + "0" * 20 + "/opa")

    # Cancelar y borrar.
    eid3 = uno(admin, "POST", "/api/evaluations", cuerpo={"input_id": "demo", "priority": "baja"}).json["id"]
    uno(admin, "POST", "/api/evaluations/{evaluacion}/delete", f"/api/evaluations/{eid3}/delete", {"confirm": True})
    uno(admin, "POST", "/api/evaluations/{evaluacion}/cancel", f"/api/evaluations/{eid3}/cancel", {})
    uno(admin, "POST", "/api/evaluations/{evaluacion}/cancel", f"/api/evaluations/{eid2}/cancel", {})
    uno(admin, "POST", "/api/evaluations/{evaluacion}/cancel", "/api/evaluations/ev-" + "0" * 20 + "/cancel", {})
    uno(admin, "POST", "/api/evaluations/{evaluacion}/delete", f"/api/evaluations/{eid2}/delete", {})
    uno(admin, "POST", "/api/evaluations/{evaluacion}/delete", f"/api/evaluations/{eid2}/delete", {"confirm": True})
    uno(admin, "POST", "/api/evaluations/{evaluacion}/delete", f"/api/evaluations/{eid2}/delete", {"confirm": True})
    uno(admin, "GET", "/api/openapi.json")


# --------------------------------------------------------------------------- inferencia

CLASES = (
    (r"pass|secret|token|hash|totp|recovery|otpauth|api[_-]?key|salt|cookie", "credencial"),
    (r"user|actor|owner|creator|display|mail|^ip$|requested_by|author|^by$", "personal"),
    (r"path|file|code|snippet|source_name|branch|repository|repo|commit|revision|ref$|url|diagram|node|edge", "codigo-fuente"),
    (r"finding|vuln|cve|severity|epss|kev|priority|rule|cwe|risk|evidence|message|sarif|score", "hallazgo"),
    (r"provider|tenant|client_id|redirect|setting|config|policy|command|parameter|image|digest", "configuracion"),
)


def clase_de(clave: str) -> str:
    for patron, clase in CLASES:
        if re.search(patron, clave, re.I):
            return clase
    return "operativo"


class Nodo:
    """Acumula las observaciones de un valor JSON en una posición del documento."""

    def __init__(self):
        self.n = 0
        self.tipos: set[str] = set()
        self.props: dict[str, Nodo] = {}
        self.cuenta: dict[str, int] = defaultdict(int)
        self.items: Nodo | None = None
        self.vistos: set = set()

    def ver(self, valor):
        self.n += 1
        if valor is None:
            self.tipos.add("null")
        elif isinstance(valor, bool):
            self.tipos.add("boolean")
        elif isinstance(valor, int):
            self.tipos.add("integer")
        elif isinstance(valor, float):
            self.tipos.add("number")
        elif isinstance(valor, str):
            self.tipos.add("string")
            if len(self.vistos) < 8:
                self.vistos.add(valor[:30])
        elif isinstance(valor, dict):
            self.tipos.add("object")
            for k, v in valor.items():
                self.props.setdefault(k, Nodo()).ver(v)
                self.cuenta[k] += 1
        elif isinstance(valor, list):
            self.tipos.add("array")
            self.items = self.items or Nodo()
            for v in valor:
                self.items.ver(v)

    def codigo(self, clave="", nivel=0) -> str:
        """Borrador con los helpers de esquemas_api; los dudosos llevan un comentario `# REVISAR`."""
        sangria = "    " * (nivel + 1)
        tipos = self.tipos - {"null"}
        anula = "null" in self.tipos
        if len(tipos) > 1:
            texto = f'libre("{clase_de(clave)}")  # REVISAR tipos mezclados: {sorted(tipos)}'
        elif not tipos:
            texto = f'cadena("{clase_de(clave)}")  # REVISAR solo se vio null'
        else:
            tipo = next(iter(tipos))
            clase = clase_de(clave)
            if tipo == "string":
                extra = f", enum={sorted(self.vistos)}  # REVISAR enum" if 0 < len(self.vistos) <= 1 and False else ""
                texto = f'cadena("{clase}"{extra})'
            elif tipo == "integer":
                texto = f'entero("{clase}")'
            elif tipo == "number":
                texto = f'_numero("{clase}")'
            elif tipo == "boolean":
                texto = f'booleano("{clase}")'
            elif tipo == "array":
                if self.items is None or self.items.n == 0:
                    texto = f'lista(libre("{clase}"))  # REVISAR lista siempre vacía'
                else:
                    texto = f"lista({self.items.codigo(clave, nivel)})"
            else:
                texto = self._objeto(clave, nivel, sangria)
        return f"anulable({texto})" if anula else texto

    def _objeto(self, clave, nivel, sangria):
        if not self.props:
            return f'libre("{clase_de(clave)}")  # REVISAR objeto vacío'
        if len(self.props) > 40:
            return f'libre("{clase_de(clave)}")  # REVISAR mapa con {len(self.props)} claves'
        lineas = [f'{sangria}"{k}": {sub.codigo(k, nivel + 1)},' for k, sub in self.props.items()]
        opcionales = [k for k in self.props if self.cuenta[k] < self.n]
        cierre = "    " * nivel + "}"
        requeridas = ""
        if opcionales:
            req = tuple(k for k in self.props if k not in opcionales)
            requeridas = f", requeridas={req!r}  # REVISAR opcionales: {opcionales}"
        return "objeto({\n" + "\n".join(lineas) + "\n" + cierre + requeridas + ")"


def proponer(observaciones: dict, solo: str = "") -> str:
    salida = []
    for (metodo, plantilla), partes in sorted(observaciones.items()):
        if solo and not plantilla.startswith(solo):
            continue
        salida.append(f"# {metodo} {plantilla}")
        entradas = partes["entrada"]
        if entradas["cuerpo"].n:
            salida.append("entrada cuerpo = " + entradas["cuerpo"].codigo("", 0))
        if entradas["consulta"]:
            salida.append("entrada consulta = " + json.dumps(sorted(entradas["consulta"])))
        for codigo, nodo in sorted(partes["salida"].items()):
            salida.append(f"salida {codigo} = " + nodo.codigo("", 0))
        for codigo, tipo in sorted(partes["otros"].items()):
            salida.append(f"salida {codigo} sin JSON ({tipo})")
        salida.append("")
    return "\n".join(salida)


def observar(core: CoreSembrado, verbo: bool = False) -> dict:
    acumulado: dict = defaultdict(lambda: {"entrada": {"cuerpo": Nodo(), "consulta": set()},
                                           "salida": defaultdict(Nodo), "otros": {}})

    def registrar(metodo, plantilla, entrada, resp):
        if verbo and resp.codigo >= 400:
            print(f"{resp.codigo} {metodo} {plantilla} {resp.contenido[:150]!r}", file=sys.stderr)
        parte = acumulado[(metodo, plantilla)]
        if isinstance(entrada["cuerpo"], dict) and resp.codigo < 400:
            parte["entrada"]["cuerpo"].ver(entrada["cuerpo"])
        parte["entrada"]["consulta"].update(entrada["consulta"])
        if "json" in resp.tipo:
            parte["salida"][str(resp.codigo)].ver(resp.json)
        else:
            parte["otros"][str(resp.codigo)] = resp.tipo

    recorrer(core.base, registrar)
    return acumulado


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--solo", default="", help="prefijo de ruta a mostrar")
    ap.add_argument("--json", action="store_true", help="observaciones crudas en lugar de borradores")
    ap.add_argument("--errores", action="store_true", help="muestra los pedidos que respondieron 4xx o 5xx")
    args = ap.parse_args()
    with contextlib.redirect_stdout(sys.stderr), CoreSembrado() as core:  # El log del Core va a stderr.
        observaciones = observar(core, args.errores)
    if args.json:
        crudo = {f"{m} {p}": {"salida": {c: sorted(n.tipos) for c, n in v["salida"].items()}, "otros": v["otros"]}
                 for (m, p), v in sorted(observaciones.items())}
        print(json.dumps(crudo, indent=1, ensure_ascii=False))
    else:
        print(proponer(observaciones, args.solo))


if __name__ == "__main__":
    main()
