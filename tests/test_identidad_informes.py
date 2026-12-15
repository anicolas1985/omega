"""Identidad, permisos e informes por evaluación contra el Core HTTP real (en proceso)."""
import hashlib
import http.cookiejar
from unittest.mock import patch
import json
import os
import subprocess
import sys
import sqlite3
import tempfile
import threading
import unittest
import zipfile
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from omega import api, auth, data, informes_guardados
from auth_apoyo import aceptar_clave_inicial

ADMIN_PASSWORD = "clave-inicial-de-prueba-2026"


class Client:
    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar),
                                                  urllib.request.ProxyHandler({}))

    def call(self, method, path, body=None, raw=False):
        headers = {"X-OMEGA-CSRF": "1"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=payload, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=20) as resp:
                content = resp.read()
                return resp.status, (content if raw else json.loads(content or b"{}"))
        except urllib.error.HTTPError as exc:
            content = exc.read()
            return exc.code, (content if raw else json.loads(content or b"{}"))

    def login(self, user, password):
        return self.call("POST", "/api/session", {"username": user, "password": password})


class IdentityAndReportsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        cls.original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS)
        data.ROOT = root / "datos"
        secret = root / "admin-password"
        secret.write_text(ADMIN_PASSWORD + "\n")
        auth.BOOTSTRAP_FILE = secret
        auth.ITERATIONS = 2_000  # costo reducido solo en pruebas
        data.initialize()
        auth.initialize()
        aceptar_clave_inicial()
        informes_guardados.initialize()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        admin = Client(cls.base)
        status, _ = admin.login("admin", ADMIN_PASSWORD)
        assert status == 200, status
        for name, role in (("ana.lista", "analista"), ("rev.sae", "revisor"), ("lec.tor", "lector")):
            status, body = admin.call("POST", "/api/users", {
                "username": name, "display": name.title(), "role": role,
                "password": "clave-de-" + name + "-segura"})
            assert status == 201, body
        cls.admin = admin

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = cls.original
        cls.temp.cleanup()

    def user(self, name):
        client = Client(self.base)
        status, body = client.login(name, "clave-de-" + name + "-segura")
        self.assertEqual(status, 200, body)
        return client

    def finished_evaluation(self, client):
        status, body = client.call("POST", "/api/evaluations", {"input_id": "demo", "priority": "alta"})
        self.assertEqual(status, 201, body)
        eid = body["id"]
        data.store_result(eid, "semgrep", json.dumps({"version": "2.1.0", "runs": [{"results": [
            {"ruleId": "omega.secreto", "level": "error", "message": {"text": "Clave en código"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/config.py"},
                                                 "region": {"startLine": 3}}}]}]}]}).encode())
        data.set_state(eid, "partial", "semgrep: succeeded, cdxgen: failed")
        return eid

    def test_dast_registra_actor_autenticado_y_rechaza_cargas_invalidas(self):
        client = self.user("ana.lista")
        ruta = "/api/evaluations/" + self.finished_evaluation(client) + "/dast"
        doc = {"actor": "otro", "origen": "motor", "resultados": [
            {"hallazgo": "H1", "estado": "inconcluso", "motivo": "Faltan datos"}]}
        self.assertEqual(self.user("lec.tor").call("POST", ruta, doc)[0], 403)
        status, saved = client.call("POST", ruta, doc)
        self.assertEqual(status, 200, saved)
        self.assertEqual(saved["cobertura"]["pendientes"], 1)
        self.assertEqual(client.call("POST", ruta, {"resultados": [{}]})[0], 400)
        status, result = client.call("GET", ruta)
        self.assertEqual(status, 200, result)
        self.assertEqual(len(result["historial"]), 1)
        registro = result["historial"][0]
        self.assertEqual((registro["actor"], registro["origen"]), ("ana.lista", "api"))

    def test_cliente_pipeline_reanuda_e_informa_cobertura_parcial(self):
        eid = self.finished_evaluation(self.user("ana.lista"))
        script = Path(__file__).resolve().parents[1] / "ops/omega/omega-ci.py"
        result = subprocess.run(
            [sys.executable, str(script), "--resume", eid, "--timeout", "10"],
            env={**os.environ, "OMEGA_URL": self.base, "OMEGA_USER": "ana.lista",
                 "OMEGA_PASSWORD": "clave-de-ana.lista-segura"},
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "id": eid, "state": "partial", "coverage": "parcial", "findings": 1, "exit_code": 2,
        })

    def test_cliente_pipeline_envia_zip_y_aplica_umbral(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "source.zip"
            with zipfile.ZipFile(archive, "w") as source:
                source.writestr("Dockerfile", "FROM busybox:1.36\n")
            script = Path(__file__).resolve().parents[1] / "ops/omega/omega-ci.py"
            env = {**os.environ, "OMEGA_URL": self.base, "OMEGA_USER": "ana.lista",
                   "OMEGA_PASSWORD": "clave-de-ana.lista-segura", "GITHUB_OUTPUT": str(Path(temp) / "out")}
            args = [sys.executable, str(script), "--zip", str(archive), "--check", "checkov-dockerfile",
                    "--fail-on", "alta", "--timeout", "12"]
            with subprocess.Popen(args, env=env, stderr=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
                line = proc.stderr.readline().strip()
                self.assertRegex(line, r"^Evaluación: ev-[0-9a-f]{20}$")
                eid = line.split()[-1]
                self.assertEqual(Path(env["GITHUB_OUTPUT"]).read_text().strip(), "evaluation-id=" + eid)
                evidence = {"engine":"checkov", "schema":1, "frameworks":["dockerfile"],
                            "findings":[{"rule":"fixture", "message":"Caso de prueba", "severity":"alta",
                                         "path":"Dockerfile", "line":1, "framework":"dockerfile"}]}
                data.store_result(eid, "checkov", json.dumps(evidence).encode())
                data.set_state(eid, "succeeded", "Fixture del worker")
                stdout, stderr = proc.communicate(timeout=15)
            self.assertEqual(proc.returncode, 1, stderr)
            self.assertEqual(json.loads(stdout)["coverage"], "completa")

    def test_sin_sesion_no_hay_datos(self):
        anon = Client(self.base)
        self.assertEqual(anon.call("GET", "/api/v3/overview")[0], 401)
        self.assertEqual(anon.call("GET", "/api/evaluations")[0], 401)
        self.assertEqual(anon.call("POST", "/api/evaluations", {"input_id": "demo", "priority": "normal"})[0], 401)
        self.assertEqual(anon.call("GET", "/salud")[0], 200)
        self.assertEqual(anon.call("GET", "/api/version")[0], 200)

    def test_login_fallido_y_bloqueo(self):
        intruso = Client(self.base)
        self.assertEqual(intruso.login("lec.tor", "incorrecta-incorrecta")[0], 401)
        self.assertEqual(intruso.login("no.existe", "incorrecta-incorrecta")[0], 401)
        admin = self.admin
        admin.call("POST", "/api/users", {"username": "bloq.ueo", "display": "Bloqueo",
                                          "role": "lector", "password": "clave-bloqueo-segura"})
        for _ in range(auth.MAX_FAILURES):
            intruso.login("bloq.ueo", "incorrecta-incorrecta")
        status, body = intruso.login("bloq.ueo", "clave-bloqueo-segura")
        self.assertEqual(status, 401)
        self.assertIn("bloqueado", body["error"])

    def test_cookie_es_httponly_y_strict(self):
        req = urllib.request.Request(self.base + "/api/session", method="POST",
            data=json.dumps({"username": "lec.tor", "password": "clave-de-lec.tor-segura"}).encode(),
            headers={"X-OMEGA-CSRF": "1", "Content-Type": "application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req) as resp:
            cookie = resp.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)

    def test_csrf_obligatorio_en_login(self):
        req = urllib.request.Request(self.base + "/api/session", method="POST",
            data=b'{"username":"admin","password":"x"}', headers={"Content-Type": "application/json"})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req)
        self.assertEqual(ctx.exception.code, 403)

    def test_permisos_por_rol(self):
        lector = self.user("lec.tor")
        # Sin alcance asignado, el lector no ve datos (decisión del 27/11/2026).
        self.assertEqual(lector.call("GET", "/api/v3/overview")[0], 403)
        self.assertEqual(lector.call("GET", "/api/session")[0], 200)
        self.assertEqual(lector.call("POST", "/api/evaluations", {"input_id": "demo", "priority": "normal"})[0], 403)
        self.assertEqual(lector.call("POST", "/api/catalog", {"kind": "institution", "name": "X Y"})[0], 403)
        self.assertEqual(lector.call("GET", "/api/users")[0], 403)
        self.assertEqual(lector.call("GET", "/api/audit")[0], 403)
        analista = self.user("ana.lista")
        self.assertEqual(analista.call("POST", "/api/catalog", {"kind": "institution", "name": "Inst analista"})[0], 201)
        self.assertEqual(analista.call("GET", "/api/users")[0], 403)

    def test_informe_por_evaluacion_en_html_pdf_y_json(self):
        analista = self.user("ana.lista")
        eid = self.finished_evaluation(analista)
        status, html = analista.call("GET", f"/api/evaluations/{eid}/reports/tecnico?format=html", raw=True)
        self.assertEqual(status, 200)
        for texto in ("INFORME TÉCNICO GENERADO POR OMEGA", "se gestiona en DefectDojo", "Herramientas y versiones",
                      "Sin digest registrado"):  # La fixture histórica no registró el Job.
            self.assertIn(texto, html.decode())
        self.assertNotIn("BORRADOR", html.decode())
        status, pdf = analista.call("GET", f"/api/evaluations/{eid}/reports/ejecutivo?format=pdf", raw=True)
        self.assertEqual(status, 200)
        self.assertTrue(pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF"))
        self.assertIn(b"GENERADO POR OMEGA", pdf)
        self.assertNotIn(b"/Author", pdf)
        self.assertNotIn(b"/Producer", pdf)
        status, documento = analista.call("GET", f"/api/evaluations/{eid}/reports/remediacion?format=json")
        self.assertEqual((status, documento["report_type"]), (200, "remediacion"))
        self.assertNotIn("approval", documento)

    def test_circuito_editorial_retirado(self):
        # La aprobación de informes pasó a DefectDojo: no hay borradores, revisión ni publicación en OMEGA.
        analista, revisor = self.user("ana.lista"), self.user("rev.sae")
        eid = self.finished_evaluation(analista)
        self.assertEqual(analista.call("POST", f"/api/evaluations/{eid}/reports/tecnico/drafts")[0], 404)
        self.assertEqual(revisor.call("GET", "/api/reports")[0], 404)
        self.assertEqual(revisor.call("GET", "/api/v3/decisions")[0], 404)
        self.assertEqual(revisor.call("POST", "/api/reports/inf-" + "a" * 20 + "/review", {"decision": "aprobar"})[0], 404)
        self.assertNotIn("borrador", auth.permissions("analista"))

    def test_versiones_guardadas_siguen_inmutables_y_se_sirven(self):
        # Las versiones que dejó el circuito editorial quedan como registro: no se modifican ni se borran.
        analista = self.user("ana.lista")
        eid = self.finished_evaluation(analista)
        contenido = json.dumps({"report_type": "tecnico", "id": eid, "marca": "versión guardada"})
        with data.connect() as con:
            con.execute("INSERT INTO report_versions(id,evaluation_id,kind,version,state,partial,content,sha256,"
                        "created_by,created) VALUES('inf-" + "b" * 20 + "',?,'tecnico',1,'publicado',1,?,?,'ana.lista','2026-11-01')",
                        (eid, contenido, hashlib.sha256(contenido.encode()).hexdigest()))
            with self.assertRaises(sqlite3.DatabaseError):
                con.execute("UPDATE report_versions SET content='{}' WHERE evaluation_id=?", (eid,))
            with self.assertRaises(sqlite3.DatabaseError):
                con.execute("DELETE FROM report_versions WHERE evaluation_id=?", (eid,))
            with self.assertRaises(sqlite3.DatabaseError):
                con.execute("DELETE FROM audit_log")
        url = self.base + f"/api/evaluations/{eid}/reports/tecnico?format=json"
        with patch.object(data, "open_input", side_effect=FileNotFoundError):
            with analista.opener.open(url) as resp:
                self.assertIsNone(resp.headers.get("Content-Disposition"))
                self.assertEqual(json.load(resp)["marca"], "versión guardada")
            with analista.opener.open(url + "&download=1") as resp:
                self.assertEqual(resp.headers.get_filename(), f"omega-{eid}-tecnico.json")
                self.assertEqual(json.load(resp)["marca"], "versión guardada")

    def test_informe_con_huella_incorrecta_no_se_entrega(self):
        analista = self.user("ana.lista")
        eid = self.finished_evaluation(analista)
        with data.connect() as con:
            con.execute("INSERT INTO report_versions(id,evaluation_id,kind,version,state,partial,content,sha256,"
                        "created_by,created) VALUES('inf-test',?,'tecnico',1,'publicado',1,?,'x','ana.lista','2026-11-01')",
                        (eid, '{"marca":"contenido alterado"}'))
        with patch.object(data, "open_input", side_effect=FileNotFoundError):
            status, body = analista.call("GET", f"/api/evaluations/{eid}/reports/tecnico?format=json")
        self.assertEqual(status, 500)
        self.assertNotIn("contenido alterado", str(body))

    def test_debe_quedar_un_admin(self):
        status, body = self.admin.call("POST", "/api/users/admin", {"role": "lector"})
        self.assertEqual(status, 400)
        self.assertIn("administrador", body["error"])


if __name__ == "__main__":
    unittest.main()
