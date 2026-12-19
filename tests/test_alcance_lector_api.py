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

    def test_lector_no_evade_el_alcance_con_un_identificador_en_la_consulta(self):
        # Regresión: un «/ev-…» escrito en la consulta o en otro tramo no habilita listados ni vistas agregadas.
        propia, ajena = "ev-" + "a" * 20, "ev-" + "b" * 20
        with data.connect() as con:
            for fila in (("inst-2", "institution", None, "I2"), ("prod-2", "product", "inst-2", "P2"),
                         ("comp-2", "component", "prod-2", "C2"), ("repo-b", "repository", "comp-2", "B"),
                         ("prod-3", "product", "inst-2", "P3"), ("comp-3", "component", "prod-3", "C3"),
                         ("repo-c", "repository", "comp-3", "C")):
                con.execute("INSERT INTO catalog_nodes(id,kind,parent_id,name,created) VALUES(?,?,?,?,?)", (*fila, "2026-01-01"))
            for eid, repo in ((propia, "repo-b"), (ajena, "repo-c")):
                con.execute("INSERT INTO evaluations(id,input_id,priority,state,token,created,updated) VALUES(?,?,?,?,?,?,?)",
                            (eid, "demo", "normal", "succeeded", "t-" + eid, "2026-01-01", "2026-01-01"))
                con.execute("INSERT INTO evaluation_context(evaluation_id,repository_id) VALUES(?,?)", (eid, repo))
        status, cuerpo = self.admin.call("POST", "/api/users", {"username": "lec.dos", "display": "lec.dos", "role": "lector",
                                                               "password": "clave-de-lec.dos-segura"})
        self.assertEqual(status, 201, cuerpo)
        self.assertEqual(self.admin.call("POST", "/api/v3/users/lec.dos/scope", {"nodes": ["prod-2"]})[0], 200)
        lector = self.como("lec.dos")
        # Lo que sí está en su alcance sigue accesible; lo ajeno, no.
        self.assertNotEqual(lector.call("GET", "/api/evaluations/" + propia)[0], 403)
        self.assertNotEqual(lector.call("GET", "/api/evaluations/" + propia + "/normalized")[0], 403)
        self.assertEqual(lector.call("GET", "/api/evaluations/" + ajena)[0], 403)
        # El identificador permitido en la consulta o en un tramo ajeno no abre vistas globales.
        for ruta in ("/api/v3/findings-search?q=password&x=/" + propia, "/api/catalog?x=/" + propia,
                     "/api/v3/evaluations?x=/" + propia, "/api/v3/overview?days=30&x=/" + propia,
                     "/api/evaluations?x=/" + propia, "/api/catalog/" + propia,
                     "/api/v3/repositories/cat-" + "c" * 20 + "/architecture?evaluation=" + propia + "&x=/" + propia):
            self.assertEqual(lector.call("GET", ruta)[0], 403, ruta)
        # Los demás roles no se acotan.
        self.assertEqual(self.admin.call("GET", "/api/catalog?x=/" + propia)[0], 200)
        # Las versiones de informe se acotan por el repositorio de su evaluación; el listado global, no se abre.
        with data.connect() as con:
            for rid, eid in (("inf-" + "a" * 20, propia), ("inf-" + "b" * 20, ajena)):
                con.execute("INSERT INTO report_versions(id,evaluation_id,kind,version,state,partial,content,sha256,"
                            "created_by,created) VALUES(?,?,'tecnico',1,'borrador',0,'{}','x','ana','2026-01-01')", (rid, eid))
        self.assertNotEqual(lector.call("GET", "/api/reports/inf-" + "a" * 20)[0], 403)
        self.assertEqual(lector.call("GET", "/api/reports/inf-" + "b" * 20 + "/html")[0], 403)
        self.assertEqual(lector.call("GET", "/api/reports?evaluation=" + propia)[0], 403)
        status, cuerpo = lector.call("GET", f"/api/evaluations/{propia}/report-versions")
        self.assertEqual((status, [r["id"] for r in cuerpo["reports"]]), (200, ["inf-" + "a" * 20]))
        self.assertEqual(lector.call("GET", f"/api/evaluations/{ajena}/report-versions")[0], 403)

    def test_permite_solo_mira_el_camino_de_la_evaluacion(self):
        lector = {"role": "lector", "username": "lec.dos"}
        propia = "ev-" + "a" * 20
        self.assertTrue(alcance.permite({"role": "analista", "username": "x"}, "/api/catalog"))
        self.assertTrue(alcance.permite({"role": "lector", "username": "x"}, "/api/session?x=1"))
        for ruta in ("/api/catalog?x=/" + propia, "/api/v3/findings-search?run=/" + propia, "/otra/" + propia,
                     "/api/v3/x/" + propia + "/y", "//api/evaluations/" + propia):
            self.assertFalse(alcance.permite(lector, ruta), ruta)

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
