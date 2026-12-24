"""Alcance del lector bajo el prefijo de ruta opcional (OMEGA_PREFIJO).

El Core recorta el prefijo para elegir la ruta; el alcance tiene que juzgar esa misma ruta y no la original. Sin eso, un
lector recibe 403 en las evaluaciones e informes de su propio alcance cuando los pide por el prefijo, que es como los
pide la interfaz web. La sesión y el estado de SSO no pasan por el alcance y funcionan con y sin prefijo.
"""
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from omega import alcance, api, auth, config, data, informes_guardados, oidc
from auth_apoyo import aceptar_clave_inicial
from test_identidad_informes import ADMIN_PASSWORD, Client

PREFIJO = "/omega"
PROPIA, AJENA = "ev-" + "a" * 20, "ev-" + "b" * 20


class AlcanceLectorConPrefijo(unittest.TestCase):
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
        cls.prefijo = patch.object(config, "PREFIJO", PREFIJO)
        cls.prefijo.start()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        cls.admin = Client(cls.base)
        assert cls.admin.login("admin", ADMIN_PASSWORD)[0] == 200
        for name, role in (("ana.uno", "analista"), ("lec.alcance", "lector"), ("lec.vacio", "lector")):
            status, body = cls.admin.call("POST", "/api/users", {"username": name, "display": name, "role": role,
                                                                 "password": "clave-de-" + name + "-segura"})
            assert status == 201, body
        with data.connect() as con:
            for fila in (("inst", "institution", None, "I"), ("prod-a", "product", "inst", "PA"),
                         ("comp-a", "component", "prod-a", "CA"), ("repo-a", "repository", "comp-a", "A"),
                         ("prod-b", "product", "inst", "PB"), ("comp-b", "component", "prod-b", "CB"),
                         ("repo-b", "repository", "comp-b", "B")):
                con.execute("INSERT INTO catalog_nodes(id,kind,parent_id,name,created) VALUES(?,?,?,?,?)",
                            (*fila, "2026-01-01"))
            for eid, repo in ((PROPIA, "repo-a"), (AJENA, "repo-b")):
                con.execute("INSERT INTO evaluations(id,input_id,priority,state,token,created,updated) "
                            "VALUES(?,?,?,?,?,?,?)", (eid, "demo", "normal", "succeeded", "t-" + eid,
                                                      "2026-01-01", "2026-01-01"))
                con.execute("INSERT INTO evaluation_context(evaluation_id,repository_id) VALUES(?,?)", (eid, repo))
        assert cls.admin.call("POST", "/api/v3/users/lec.alcance/scope", {"nodes": ["prod-a"]})[0] == 200

    @classmethod
    def tearDownClass(cls):
        cls.prefijo.stop()
        cls.server.shutdown()
        cls.server.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = cls.original
        cls.temp.cleanup()

    def como(self, name):
        client = Client(self.base)
        status, body = client.login(name, "clave-de-" + name + "-segura")
        self.assertEqual(status, 200, body)
        return client

    def test_el_lector_con_alcance_entra_por_el_prefijo(self):
        self.assertEqual(self.como("lec.alcance").call("GET", PREFIJO + "/api/session")[0], 200)

    def test_lo_propio_si_y_lo_ajeno_no_bajo_el_prefijo(self):
        lector = self.como("lec.alcance")
        self.assertNotEqual(lector.call("GET", f"{PREFIJO}/api/evaluations/{PROPIA}")[0], 403)
        self.assertNotEqual(lector.call("GET", f"{PREFIJO}/api/evaluations/{PROPIA}/normalized")[0], 403)
        self.assertEqual(lector.call("GET", f"{PREFIJO}/api/evaluations/{AJENA}")[0], 403)
        # Sin prefijo la regla es la misma: lo ajeno sigue denegado.
        self.assertEqual(lector.call("GET", f"/api/evaluations/{AJENA}")[0], 403)

    def test_los_informes_siguen_la_misma_regla_bajo_el_prefijo(self):
        propio, ajeno = "inf-" + "a" * 20, "inf-" + "b" * 20
        with data.connect() as con:
            for rid, eid in ((propio, PROPIA), (ajeno, AJENA)):
                con.execute("INSERT INTO report_versions(id,evaluation_id,kind,version,state,partial,content,sha256,"
                            "created_by,created) VALUES(?,?,'tecnico',1,'borrador',0,'{}','x','ana','2026-01-01')",
                            (rid, eid))
        lector = self.como("lec.alcance")
        self.assertNotEqual(lector.call("GET", f"{PREFIJO}/api/reports/{propio}")[0], 403)
        self.assertEqual(lector.call("GET", f"{PREFIJO}/api/reports/{ajeno}/html")[0], 403)
        status, cuerpo = lector.call("GET", f"{PREFIJO}/api/evaluations/{PROPIA}/report-versions")
        self.assertEqual((status, [r["id"] for r in cuerpo["reports"]]), (200, [propio]))
        self.assertEqual(lector.call("GET", f"{PREFIJO}/api/evaluations/{AJENA}/report-versions")[0], 403)

    def test_el_prefijo_no_abre_listados_ni_rutas_parecidas(self):
        # Ninguna de estas debe habilitarse por llevar un identificador permitido ni por parecerse al prefijo.
        lector = self.como("lec.alcance")
        for ruta in (f"{PREFIJO}/api/catalog?x=/{PROPIA}", f"{PREFIJO}/api/v3/evaluations?x=/{PROPIA}",
                     f"{PREFIJO}/api/v3/overview?x=/{PROPIA}", f"/omegax/api/evaluations/{PROPIA}",
                     f"{PREFIJO}{PREFIJO}/api/evaluations/{PROPIA}", f"{PREFIJO}//api/evaluations/{PROPIA}",
                     f"{PREFIJO}/../api/evaluations/{PROPIA}"):
            self.assertEqual(lector.call("GET", ruta)[0], 403, ruta)

    def test_lector_sin_alcance_solo_ve_su_sesion_bajo_el_prefijo(self):
        lector = self.como("lec.vacio")
        self.assertEqual(lector.call("GET", PREFIJO + "/api/session")[0], 200)
        self.assertEqual(lector.call("GET", PREFIJO + "/api/oidc/status")[0], 200)
        for ruta in (PREFIJO + "/api/catalog", PREFIJO + "/api/v3/evaluations", f"{PREFIJO}/api/evaluations/{PROPIA}"):
            self.assertEqual(lector.call("GET", ruta)[0], 403, ruta)

    def test_los_demas_roles_no_cambian_bajo_el_prefijo(self):
        self.assertEqual(self.admin.call("GET", f"{PREFIJO}/api/catalog?x=/{PROPIA}")[0], 200)
        self.assertEqual(self.como("ana.uno").call("GET", PREFIJO + "/api/session")[0], 200)


if __name__ == "__main__":
    unittest.main()
