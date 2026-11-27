import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega import data
from omega.web import deteccion, source


def ids(rutas):
    perfil = deteccion.detectar(rutas, {})
    return {c["id"] for c in source.plan(perfil, rutas, None)["checks"]}


class ControlesAplicables(unittest.TestCase):
    def test_sin_codigo_ni_iac_no_aparecen_reglas_de_datos_ni_iac(self):
        controles = ids(["README.md", "notas.txt"])
        self.assertNotIn("data-rules", controles)
        self.assertNotIn("iac", controles)

    def test_con_codigo_y_dockerfile_aparecen(self):
        controles = ids(["app/main.py", "Dockerfile"])
        self.assertIn("data-rules", controles)
        self.assertIn("iac", controles)

    def test_cada_control_informa_que_se_detecto_en_el_codigo(self):
        rutas = ["app/Main.java", "app/util.py", "pom.xml", "web/package.json", "Dockerfile"]
        perfil = deteccion.detectar(rutas, {})
        detectado = {c["id"]: c["detectado"] for c in source.plan(perfil, rutas, None)["checks"]}
        self.assertEqual(detectado["sbom"], ["Maven", "npm"])
        self.assertEqual(detectado["iac"], ["dockerfile"])
        self.assertIn("python", detectado["data-rules"])

    def test_los_inventarios_se_distinguen_de_los_controles_con_hallazgos(self):
        from omega.web import control_library
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            tipo = {c["id"]: c["kind"] for c in control_library.controls()}
        self.assertEqual(tipo["sbom"], "inventario")
        self.assertEqual(tipo["cbom"], "inventario")
        self.assertEqual(tipo["sca"], "hallazgos")


if __name__ == "__main__":
    unittest.main()
