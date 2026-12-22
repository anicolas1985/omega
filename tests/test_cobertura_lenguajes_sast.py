"""Semgrep se ofrece también en repositorios solo de Go, Kotlin, PHP o Ruby.

reglas.yml trae reglas para esos cuatro lenguajes, pero la lista que decide si Semgrep aplica no los incluía:
un repositorio solo de uno de ellos no recibía SAST. DAST no cambia: solo sabe arrancar aplicaciones
Node, Java, Python y ASP.NET Core, así que sigue ofreciéndose únicamente con esos lenguajes.
"""
import unittest
from unittest import mock

from omega import engines, extended
from omega.web import backlog, deteccion, source

NUEVOS = {
    "golang": ["go.mod", "cmd/main.go"],
    "kotlin": ["build.gradle.kts", "src/main/kotlin/App.kt"],
    "php": ["composer.json", "public/index.php"],
    "ruby": ["Gemfile", "app/app.rb"],
}
HABILITADOS = ["semgrep", "dast"]


def opciones(rutas):
    perfil = deteccion.detectar(rutas, {})
    return perfil, {o["motor"] for o in source.scan_choices(perfil, rutas, HABILITADOS)}


class SemgrepEnLenguajesNuevos(unittest.TestCase):
    def test_se_detectan_con_el_nombre_que_espera_la_lista(self):
        for lenguaje, rutas in NUEVOS.items():
            with self.subTest(lenguaje=lenguaje):
                self.assertIn(lenguaje, deteccion.detectar(rutas, {}).lenguajes)

    def test_semgrep_se_ofrece_en_repos_de_un_solo_lenguaje_nuevo(self):
        for lenguaje, rutas in NUEVOS.items():
            with self.subTest(lenguaje=lenguaje):
                self.assertIn("semgrep", opciones(rutas)[1])

    def test_el_plan_incluye_sast_y_reglas_de_datos(self):
        for lenguaje, rutas in NUEVOS.items():
            with self.subTest(lenguaje=lenguaje):
                perfil = deteccion.detectar(rutas, {})
                with mock.patch.object(engines, "enabled_names", return_value=["semgrep"]):
                    ids = {c["id"] for c in source.plan(perfil, rutas, set())["checks"]}
                self.assertIn("sast", ids)
                self.assertIn("data-rules", ids)

    def test_sast_deja_de_figurar_como_brecha(self):
        for lenguaje, rutas in NUEVOS.items():
            with self.subTest(lenguaje=lenguaje):
                perfil = deteccion.detectar(rutas, {})
                with mock.patch.object(engines, "enabled_names", return_value=["semgrep"]):
                    self.assertNotIn(("SAST", lenguaje), backlog.missing(perfil, rutas, {"sast"}))

    def test_un_repo_sin_lenguaje_reconocido_sigue_sin_semgrep(self):
        self.assertNotIn("semgrep", opciones(["README.md", "docs/guia.txt"])[1])


class DastNoCambia(unittest.TestCase):
    def test_no_se_ofrece_en_repos_solo_de_lenguajes_nuevos(self):
        for lenguaje, rutas in NUEVOS.items():
            with self.subTest(lenguaje=lenguaje):
                self.assertNotIn("dast", opciones(rutas)[1])

    def test_sigue_ofreciendose_en_los_lenguajes_que_sabe_arrancar(self):
        casos = {
            "javascript": ["package.json", "index.js"],
            "python": ["requirements.txt", "app.py"],
            "java": ["pom.xml", "src/main/java/App.java"],
            "csharp": ["App.csproj", "Controllers/HomeController.cs"],
        }
        for lenguaje, rutas in casos.items():
            with self.subTest(lenguaje=lenguaje):
                self.assertIn("dast", opciones(rutas)[1])

    def test_un_repo_mixto_con_lenguaje_nuevo_y_node_sigue_ofreciendo_dast(self):
        self.assertIn("dast", opciones(["go.mod", "main.go", "web/package.json", "web/index.js"])[1])

    def test_la_lista_de_semgrep_conserva_los_cinco_originales(self):
        self.assertTrue({"python", "javascript", "typescript", "java", "csharp"} <= extended.LANGUAGES["semgrep"])
        self.assertEqual(extended.DAST_LANGUAGES, {"python", "javascript", "typescript", "java", "csharp"})


if __name__ == "__main__":
    unittest.main()
