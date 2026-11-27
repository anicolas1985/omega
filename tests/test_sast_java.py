import unittest

from omega import engines, extended
from omega.web import backlog, deteccion


class SastJavaTest(unittest.TestCase):
    def test_java_cuenta_como_lenguaje_de_semgrep(self):
        self.assertIn("java", extended.LANGUAGES["semgrep"])

    def test_un_repo_java_no_queda_sin_herramienta_para_sast(self):
        rutas = ["pom.xml", "src/main/java/App.java"]
        perfil = deteccion.detectar(rutas, {})
        brechas = backlog.missing(perfil, rutas, {"sast"})
        self.assertNotIn(("SAST", "java"), brechas)

    def test_el_paso_de_sast_usa_semgrep(self):
        self.assertEqual(engines.CHECKS["sast"][1], "semgrep")


if __name__ == "__main__":
    unittest.main()
