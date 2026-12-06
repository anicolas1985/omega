"""El motor dast queda registrado: imagen por digest desde el lock, depende de semgrep y no es elegible por el usuario."""
import re
import unittest

from omega import engines
from omega.web import source


class RegistroDast(unittest.TestCase):
    def test_contrato_depende_de_semgrep_y_escribe_dast_json(self):
        c = engines.CONTRACTS["dast"]
        self.assertEqual(c["depends"], ["semgrep"])
        self.assertEqual(c["output"], "dast.json")
        self.assertEqual(c["command"], ["python3", "/opt/omega-dast/correr.py"])

    def test_imagen_sale_del_lock_con_digest(self):
        self.assertRegex(engines.enabled_images()["dast"],
                         r"^ghcr\.io/anicolas1985/omega-v2-dast@sha256:[0-9a-f]{64}$")

    def test_release_manifest_incluye_dast(self):
        self.assertIn("dast", engines.release_manifest()["engines"])

    def test_no_aparece_como_motor_elegible(self):
        class Perfil:
            lenguajes = ["javascript"]
            marcos_iac = []
        opciones = source.scan_choices(Perfil(), ["app/package.json", "app/index.js"])
        self.assertNotIn("dast", [o["motor"] for o in opciones])


if __name__ == "__main__":
    unittest.main()
