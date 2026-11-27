"""Permisos, doble control y alcance del lector contra el Core HTTP real (en proceso)."""
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

from omega import alcance, api, approvals, auth, data, excepciones
from test_identidad_informes import ADMIN_PASSWORD, Client

HALLAZGO = {"id": "h1", "engine": "semgrep", "rule": "r1", "path": "a.py", "severity": "alta"}


def en(dias):
    return (datetime.now(timezone.utc).date() + timedelta(days=dias)).isoformat()


class ExcepcionesApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        cls.original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS)
        data.ROOT = root / "datos"
        secret = root / "admin-password"
        secret.write_text(ADMIN_PASSWORD + "\n")
        auth.BOOTSTRAP_FILE = secret
        auth.ITERATIONS = 2_000
        data.initialize()
        auth.initialize()
        approvals.initialize()
        excepciones.initialize()
        alcance.initialize()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        admin = Client(cls.base)
        assert admin.login("admin", ADMIN_PASSWORD)[0] == 200
        for name, role in (("ana.uno", "analista"), ("rev.uno", "revisor"), ("lec.uno", "lector"), ("aud.uno", "auditor")):
            status, body = admin.call("POST", "/api/users", {"username": name, "display": name, "role": role,
                                                             "password": "clave-de-" + name + "-segura"})
            assert status == 201, body
        cls.admin = admin

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = cls.original
        cls.temp.cleanup()

    def como(self, name):
        client = Client(self.base)
        status, body = client.login(name, "clave-de-" + name + "-segura")
        self.assertEqual(status, 200, body)
        return client

    def proponer(self, client, repo="repo-1", hallazgo=None):
        return client.call("POST", "/api/v3/exceptions", {"repository_id": repo, "finding": hallazgo or HALLAZGO,
                                                         "reason": "riesgo aceptado por el responsable", "expires": en(10)})

    def test_flujo_con_doble_control_y_roles(self):
        analista, revisor = self.como("ana.uno"), self.como("rev.uno")
        status, creada = self.proponer(analista)
        self.assertEqual(status, 201, creada)
        eid = creada["id"]
        self.assertEqual(analista.call("POST", f"/api/v3/exceptions/{eid}/approve", {})[0], 403)  # analista no aprueba
        status, aprobada = revisor.call("POST", f"/api/v3/exceptions/{eid}/approve", {"note": "ok"})
        self.assertEqual((status, aprobada["state"]), (200, "aprobada"))
        self.assertEqual(self.como("lec.uno").call("GET", "/api/v3/exceptions")[0], 403)  # el lector no las ve
        status, vista = self.como("aud.uno").call("GET", "/api/v3/exceptions")
        self.assertEqual(status, 200)
        self.assertTrue(any(i["id"] == eid for i in vista["items"]))

    def test_proponente_no_aprueba_su_propia_excepcion(self):
        # El administrador hereda proponer y aprobar, pero no puede decidir la que propuso.
        status, creada = self.proponer(self.admin, hallazgo={**HALLAZGO, "id": "h2"})
        self.assertEqual(status, 201, creada)
        status, cuerpo = self.admin.call("POST", f"/api/v3/exceptions/{creada['id']}/approve", {})
        self.assertEqual(status, 409, cuerpo)

    def test_auditor_no_puede_modificar(self):
        auditor = self.como("aud.uno")
        self.assertEqual(self.proponer(auditor, hallazgo={**HALLAZGO, "id": "h3"})[0], 403)
        self.assertEqual(auditor.call("POST", "/api/v3/exceptions/caps", {"caps": {"alta": 5}})[0], 403)

    def test_lector_con_alcance_queda_acotado(self):
        with data.connect() as con:
            for fila in (("inst", "institution", None, "I"), ("prod", "product", "inst", "P"),
                         ("comp", "component", "prod", "C"), ("repo-a", "repository", "comp", "A")):
                con.execute("INSERT INTO catalog_nodes(id,kind,parent_id,name,created) VALUES(?,?,?,?,?)", (*fila, "2026-01-01"))
        status, cuerpo = self.admin.call("POST", "/api/v3/users/lec.uno/scope", {"nodes": ["prod"]})
        self.assertEqual((status, cuerpo["scope"]), (200, ["prod"]))
        lector = self.como("lec.uno")
        self.assertEqual(lector.call("GET", "/api/v3/pipeline")[0], 403)
        self.assertEqual(lector.call("GET", "/api/session")[0], 200)
        self.assertEqual(self.admin.call("POST", "/api/v3/users/ana.uno/scope", {"nodes": ["prod"]})[0], 400)


if __name__ == "__main__":
    unittest.main()
