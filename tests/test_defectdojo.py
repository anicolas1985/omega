"""Integración DefectDojo contra un servidor simulado: todos los hallazgos, mapeo y modos (#9)."""
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path

from omega import auth, catalog, data, defectdojo, inteligencia


class FakeResponse(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): return False


class FakeOpener:
    def __init__(self, fail=None):
        self.requests, self.fail = [], fail
    def open(self, req, timeout=0):
        self.requests.append(req)
        if self.fail:
            raise urllib.error.HTTPError(req.full_url, self.fail, "x", {}, io.BytesIO(b'{"detail":"token invalido"}'))
        return FakeResponse(b'{"test": 77}')


class DefectDojoTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.saved = (data.ROOT, defectdojo.TOKEN_FILE, auth.BOOTSTRAP_FILE)
        data.ROOT = root / "datos"
        auth.BOOTSTRAP_FILE = root / "sin-alta"
        defectdojo.TOKEN_FILE = root / "token"
        data.initialize(); auth.initialize(); inteligencia.initialize(); defectdojo.initialize()
        inst = catalog.add("institution", "Inst")
        prod = catalog.add("product", "Home Banking", inst["id"])
        comp = catalog.add("component", "API Pagos", prod["id"])
        repo = catalog.add("repository", "pagos-api", comp["id"])
        self.eid = data.create("demo", "normal", repository_id=repo["id"])
        data.store_result(self.eid, "trivy", json.dumps({"SchemaVersion": 2, "Results": [{"Target": "pom.xml",
            "Vulnerabilities": [{"VulnerabilityID": "CVE-2021-44228", "PkgName": "log4j-core", "InstalledVersion": "2.14.1",
                                 "FixedVersion": "2.17.1", "Severity": "CRITICAL", "Title": "Log4Shell",
                                 "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2021-44228"}]}]}).encode())
        data.store_result(self.eid, "semgrep", json.dumps({"version": "2.1.0", "runs": [{"results": [
            {"ruleId": "info.regla", "level": "note", "message": {"text": "informativo"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}]}]}]}).encode())
        data.set_state(self.eid, "partial", "x")

    def tearDown(self):
        data.ROOT, defectdojo.TOKEN_FILE, auth.BOOTSTRAP_FILE = self.saved
        self.temp.cleanup()

    def configure(self, mode="supervisado"):
        defectdojo.TOKEN_FILE.write_text("token-de-prueba-dd")
        return defectdojo.save_config("admin", {"url": "https://defectdojo.lab:8443/", "mode": mode, "product_type": "SAE"})

    def test_configuracion_valida_y_token_fuera_de_la_base(self):
        with self.assertRaises(ValueError):
            defectdojo.save_config("admin", {"url": "http://inseguro", "mode": "supervisado"})
        with self.assertRaises(ValueError):
            defectdojo.save_config("admin", {"url": "https://user:pw@host", "mode": "supervisado"})
        cfg = self.configure()
        self.assertTrue(cfg["listo"])
        self.assertEqual(cfg["url"], "https://defectdojo.lab:8443")
        self.assertNotIn("token", json.dumps(cfg).replace("token_configurado", ""))

    def test_verificacion_tls_se_guarda_y_se_devuelve(self):
        defectdojo.TOKEN_FILE.write_text("token-de-prueba-dd")
        cfg = defectdojo.save_config("admin", {"url": "https://defectdojo.lab:8443/", "mode": "supervisado",
                                               "product_type": "SAE", "verify_tls": False})
        self.assertFalse(cfg["verify_tls"])
        cfg = defectdojo.save_config("admin", {"url": "https://defectdojo.lab:8443/", "mode": "supervisado",
                                               "product_type": "SAE", "verify_tls": True})
        self.assertTrue(cfg["verify_tls"])

    def test_envia_todos_los_hallazgos_con_mapeo(self):
        self.configure()
        opener = FakeOpener()
        result = defectdojo.send(self.eid, "rev.sae", opener=opener)
        self.assertEqual((result["state"], result["findings"], result["test_id"]), ("enviado", 2, 77))
        req = opener.requests[0]
        self.assertEqual(req.full_url, "https://defectdojo.lab:8443/api/v2/import-scan/")
        self.assertEqual(req.headers["Authorization"], "Token token-de-prueba-dd")
        body = req.data.decode()
        for expected in ("Generic Findings Import", "Home Banking / API Pagos", "Repo pagos-api", "SAE",
                         "CVE-2021-44228", "Actualizar log4j-core de 2.14.1 a 2.17.1", '"severity": "Info"',
                         '"severity": "Critical"', "unique_id_from_tool"):
            self.assertIn(expected, body)
        self.assertIn('name="product_type_name"\r\n\r\nInst', body)
        self.assertEqual(defectdojo.history(self.eid)[0]["state"], "enviado")

    def test_resumen_muestra_los_parametros_sin_token(self):
        self.configure()
        r = defectdojo.resumen(self.eid)
        self.assertEqual(r["tipo_producto"], "Inst")
        self.assertEqual(r["producto"], "Home Banking / API Pagos")
        self.assertEqual(r["engagement"], "Repo pagos-api")
        self.assertEqual(r["hallazgos"], 2)
        self.assertEqual(r["rama"], "Sin registrar")
        self.assertNotIn("token-de-prueba-dd", json.dumps(r))

    def test_error_http_queda_registrado(self):
        self.configure()
        result = defectdojo.send(self.eid, "rev.sae", opener=FakeOpener(fail=401))
        self.assertEqual(result["state"], "error")
        self.assertIn("401", result["detail"])

    def test_no_configurado_o_evaluacion_en_curso(self):
        with self.assertRaises(ValueError):
            defectdojo.send(self.eid, "rev.sae", opener=FakeOpener())
        self.configure()
        running = data.create("demo", "normal")
        with self.assertRaises(ValueError):
            defectdojo.send(running, "rev.sae", opener=FakeOpener())

    def test_automatico_solo_posteriores_y_con_tope_de_errores(self):
        self.configure("automatico")
        self.assertEqual(defectdojo.auto_pending(), [])  # la evaluación es anterior a la activación
        nueva = data.create("demo", "normal")
        data.set_state(nueva, "succeeded", "")
        self.assertEqual(defectdojo.auto_pending(), [nueva])
        for _ in range(3):
            defectdojo.send(nueva, "automatico", opener=FakeOpener(fail=500))
        self.assertEqual(defectdojo.auto_pending(), [])


if __name__ == "__main__":
    unittest.main()


class TipoProductoTest(unittest.TestCase):
    def test_usa_institucion_del_catalogo(self):
        self.assertEqual(defectdojo.tipo_producto({"institution": "Banca Norte"}, {"product_type": "OMEGA"}), "Banca Norte")

    def test_respaldo_sin_catalogo(self):
        self.assertEqual(defectdojo.tipo_producto({"institution": ""}, {"product_type": "OMEGA"}), "OMEGA")
        self.assertEqual(defectdojo.tipo_producto({}, {"product_type": "OMEGA"}), "OMEGA")
