"""Alcance del lector y rutas retiradas, contra el Core HTTP real (en proceso)."""
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from omega import alcance, api, auth, data, informes_guardados, oidc
from auth_apoyo import aceptar_clave_inicial
from test_identidad_informes import ADMIN_PASSWORD, Client


class AlcanceLectorApi(unittest.TestCase):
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
        aceptar_clave_inicial()
        informes_guardados.initialize()
        alcance.initialize()
        oidc.initialize()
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

    def test_las_excepciones_ya_no_existen_en_omega(self):
        # El riesgo aceptado se gestiona en DefectDojo: OMEGA no expone ni acepta excepciones.
        self.assertEqual(self.admin.call("GET", "/api/v3/exceptions")[0], 404)
        self.assertEqual(self.admin.call("POST", "/api/v3/exceptions", {"repository_id": "repo-1"})[0], 404)
        self.assertEqual(self.admin.call("GET", "/v3/excepciones.js", raw=True)[0], 404)
        for rol in ("analista", "revisor", "auditor"):
            self.assertFalse({"ver_excepciones", "proponer_excepcion", "aprobar_excepcion"} & auth.permissions(rol))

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

    def test_lector_sin_alcance_no_ve_datos(self):
        status, cuerpo = self.admin.call("POST", "/api/users", {"username": "lec.vacio", "display": "lec.vacio",
                                                               "role": "lector", "password": "clave-de-lec.vacio-segura"})
        self.assertEqual(status, 201, cuerpo)
        lector = self.como("lec.vacio")
        self.assertEqual(lector.call("GET", "/api/session")[0], 200)
        self.assertEqual(lector.call("GET", "/api/oidc/status")[0], 200)
        for ruta in ("/api/v3/evaluations", "/api/evaluations", "/api/catalog", "/api/v3/overview",
                     "/api/v3/findings-search", "/api/v3/pipeline", "/api/settings/defectdojo"):
            self.assertEqual(lector.call("GET", ruta)[0], 403, ruta)


if __name__ == "__main__":
    unittest.main()
