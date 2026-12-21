"""El motor dast queda registrado: imagen por digest desde el lock, depende de semgrep y no es elegible por el usuario."""
import re
import unittest

from omega import config, engines
from omega.web import source


class RegistroDast(unittest.TestCase):
    def test_contrato_depende_de_semgrep_y_escribe_dast_json(self):
        c = engines.CONTRACTS["dast"]
        self.assertEqual(c["depends"], ["semgrep"])
        self.assertEqual(c["output"], "dast.json")
        self.assertEqual(c["command"], ["python3", "/opt/omega-dast/correr.py"])

    def test_imagen_sale_del_lock_con_digest(self):
        self.assertRegex(engines.enabled_images()["dast"],
                         "^" + re.escape(config.REGISTRY) + r"/omega-v2-dast@sha256:[0-9a-f]{64}$")

    def test_release_manifest_incluye_dast(self):
        self.assertIn("dast", engines.release_manifest()["engines"])

    def test_se_ofrece_solo_con_codigo_para_semgrep(self):
        class Perfil:
            lenguajes = ["javascript"]
            marcos_iac = []
        con_codigo = source.scan_choices(Perfil(), ["app/package.json", "app/index.js"])
        self.assertIn("dast", [o["motor"] for o in con_codigo])
        class SinCodigo:
            lenguajes = []
            marcos_iac = []
        sin_codigo = source.scan_choices(SinCodigo(), ["README.md"])
        self.assertNotIn("dast", [o["motor"] for o in sin_codigo])

    def test_aparece_en_la_lista_de_controles(self):
        from omega.web import control_library
        self.assertIn("dast", control_library.INFO)
        self.assertEqual(control_library.technologies("dast"), ["Aplicaciones web (Node, Python, Java, ASP.NET Core)"])


if __name__ == "__main__":
    unittest.main()
