"""Respuestas de error de la API: qué mensaje llega al usuario y qué queda en el log."""
import contextlib
import io
import sqlite3
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from omega import alcance, api, auth, catalog, data, informes_guardados
from omega.errores import EntradaInvalida
from test_identidad_informes import ADMIN_PASSWORD, Client


class ErroresDeLaApi(unittest.TestCase):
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
        informes_guardados.initialize()
        alcance.initialize()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.admin = Client("http://127.0.0.1:%d" % cls.server.server_address[1])
        assert cls.admin.login("admin", ADMIN_PASSWORD)[0] == 200

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = cls.original
        cls.temp.cleanup()

    @contextlib.contextmanager
    def falla(self, modulo, nombre, excepcion):
        original = getattr(modulo, nombre)

        def romper(*_a, **_k):
            raise excepcion
        setattr(modulo, nombre, romper)
        try:
            yield
        finally:
            setattr(modulo, nombre, original)

    def test_entrada_invalida_hereda_de_value_error(self):
        self.assertTrue(issubclass(EntradaInvalida, ValueError))

    def test_mensaje_de_omega_llega_al_usuario(self):
        status, cuerpo = self.admin.call("POST", "/api/catalog", {"kind": "planeta", "name": "Marte"})
        self.assertEqual((status, cuerpo["error"]), (400, "Tipo de entidad desconocido"))

    def test_value_error_ajeno_no_se_muestra(self):
        with self.falla(catalog, "add", ValueError("'/datos/omega-v2.sqlite3' is not in the subpath of '/x'")):
            status, cuerpo = self.admin.call("POST", "/api/catalog", {"kind": "institution", "name": "Inst"})
        self.assertEqual((status, cuerpo["error"]), (400, "Datos inválidos"))

    def test_error_interno_responde_500_con_referencia_y_sin_detalles(self):
        log = io.StringIO()
        with self.falla(data, "list_evaluations", sqlite3.OperationalError("database is locked: /datos/x")), \
                contextlib.redirect_stdout(log):
            status, cuerpo = self.admin.call("GET", "/api/evaluations?repository=cat-" + "a" * 20)
        self.assertEqual(status, 500)
        self.assertTrue(cuerpo["error"].startswith("Error interno de OMEGA. Referencia: "), cuerpo)
        ref = cuerpo["error"].rsplit(" ", 1)[1]
        linea = [x for x in log.getvalue().splitlines() if "error interno" in x]
        self.assertEqual(len(linea), 1, log.getvalue())
        self.assertIn("ref=" + ref, linea[0])
        self.assertIn("GET /api/evaluations OperationalError en ", linea[0])
        # Ni el mensaje de la excepción ni la consulta de la URL quedan en el log.
        self.assertNotIn("database is locked", linea[0])
        self.assertNotIn("repository=", linea[0])

    def test_os_error_en_post_es_500_sin_la_ruta_interna(self):
        with self.falla(catalog, "add", FileNotFoundError(2, "No such file", "/datos/inputs/secreto.zip")), \
                contextlib.redirect_stdout(io.StringIO()):
            status, cuerpo = self.admin.call("POST", "/api/catalog", {"kind": "institution", "name": "Inst"})
        self.assertEqual(status, 500)
        self.assertNotIn("/datos", cuerpo["error"])

    def test_evaluacion_inexistente_en_historial_de_defectdojo_es_404(self):
        status, cuerpo = self.admin.call("GET", "/api/evaluations/ev-" + "0" * 20 + "/defectdojo")
        self.assertEqual((status, cuerpo["error"]), (404, "Evaluación inexistente"))


if __name__ == "__main__":
    unittest.main()
