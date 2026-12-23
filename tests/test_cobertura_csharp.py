import unittest
from unittest import mock

from omega import analisis, engines, extended
from omega.web import backlog, control_library, deteccion, findings_search, source

RUTAS_CSHARP = ["App.csproj", "Controllers/HomeController.cs"]
RUTAS_PYTHON = ["requirements.txt", "app.py"]
RUTAS_JAVA = ["pom.xml", "src/main/java/App.java"]
FUNCIONES = {"sast", "dataflow"}


def brechas(rutas, habilitados=("semgrep",), funciones=FUNCIONES):
    perfil = deteccion.detectar(rutas, {})
    with mock.patch.object(engines, "enabled_names", return_value=list(habilitados)):
        return backlog.missing(perfil, rutas, funciones)


class BacklogCsharp(unittest.TestCase):
    def test_semgrep_cubre_sast_y_flujo_de_datos_en_csharp(self):
        self.assertEqual(brechas(RUTAS_CSHARP), [])

    def test_sin_semgrep_csharp_queda_con_brechas(self):
        r = brechas(RUTAS_CSHARP, habilitados=())
        self.assertIn(("SAST", "csharp"), r)
        self.assertIn(("Flujo de datos", "csharp"), r)

    def test_otros_lenguajes_no_cambian(self):
        # Semgrep sigue cubriendo SAST en Python y Java, pero no cuenta como Flujo de datos.
        for rutas, lenguaje in ((RUTAS_PYTHON, "python"), (RUTAS_JAVA, "java")):
            r = brechas(rutas)
            self.assertNotIn(("SAST", lenguaje), r)
            self.assertIn(("Flujo de datos", lenguaje), r)
            self.assertEqual(brechas(rutas, funciones={"sast"}), [])

    def test_bearer_sigue_cubriendo_flujo_de_datos_en_python(self):
        r = brechas(RUTAS_PYTHON, habilitados=("semgrep", "bearer"), funciones=FUNCIONES | {"bearer"})
        self.assertEqual(r, [])


class CableadoCsharp(unittest.TestCase):
    def test_idiomas_por_control(self):
        self.assertIn("csharp", extended.LANGUAGES["semgrep"])
        self.assertEqual(extended.check_languages("dataflow", "semgrep"), {"csharp"})
        self.assertEqual(extended.check_languages("sast", "semgrep"), extended.LANGUAGES["semgrep"])
        self.assertEqual(extended.check_languages("guarddog", "guarddog"), extended.LANGUAGES["guarddog"])

    def test_capabilities_for_semgrep(self):
        self.assertEqual(engines.CHECKS["dataflow"][1], "semgrep")
        self.assertEqual(engines.capabilities_for("semgrep", {"sast", "dataflow"}), ["SAST", "Flujo de datos"])
        self.assertEqual(engines.capabilities_for("semgrep", {"sast"}), ["SAST"])
        self.assertEqual(engines.capabilities_for("semgrep", {"dataflow"}), ["Flujo de datos"])

    def test_dataflow_con_reglas_de_datos_conserva_las_reglas_propias(self):
        comando = engines.scan_command("semgrep", {"dataflow", "data-rules"})
        self.assertIn("/salida/reglas_omega.yml", comando)
        self.assertIn("/salida/reglas_datos.yaml", comando)
        solo_datos = engines.scan_command("semgrep", {"data-rules"})
        self.assertNotIn("/salida/reglas_omega.yml", solo_datos)

    def test_clasifica_hallazgos_de_flujo(self):
        self.assertEqual(analisis._capacidad_semgrep("reglas.omega-csharp-flujo-sql"), "Flujo de datos")
        for regla in ("reglas.omega-flujo-java-sqli", "omega-flujo-csharp-sqli", "reglas.omega-flujo-js-sqli", "omega-flujo-python-sqli"):
            self.assertEqual(analisis._capacidad_semgrep(regla), "Flujo de datos")
        self.assertEqual(analisis._capacidad_semgrep("reglas.omega-java-flujo-falso"), "SAST")
        self.assertEqual(analisis._capacidad_semgrep("omega-csharp-sql-concatenado"), "SAST")
        self.assertEqual(analisis._capacidad_semgrep("banco.pan"), "Datos sensibles")

    def test_origen_del_hallazgo(self):
        h = {"engine": "semgrep", "capability": "Flujo de datos"}
        self.assertEqual(findings_search.origin_control(h), "dataflow")

    def test_biblioteca_de_controles(self):
        grupo, descripcion = control_library.INFO["dataflow"]
        self.assertEqual(grupo, "Flujo de datos")
        self.assertIn("intra-función", descripcion)
        self.assertIn("C#", control_library.INFO["sast"][1])
        self.assertEqual(control_library.technologies("dataflow"), ["csharp"])
        self.assertEqual(control_library.applicability("dataflow"), "csharp")
        self.assertIn("csharp", control_library.technologies("sast"))

    def test_plan_muestra_flujo_de_datos_solo_en_csharp(self):
        def ids(rutas):
            perfil = deteccion.detectar(rutas, {})
            with mock.patch.object(engines, "enabled_names", return_value=["semgrep"]):
                plan = source.plan(perfil, rutas, set())
            return {c["id"] for c in plan["checks"]}, plan["checks"]
        con_cs, checks = ids(RUTAS_CSHARP)
        self.assertIn("dataflow", con_cs)
        self.assertEqual(next(c for c in checks if c["id"] == "dataflow")["detectado"], ["csharp"])
        self.assertNotIn("dataflow", ids(RUTAS_PYTHON)[0])
        self.assertIn("sast", ids(RUTAS_PYTHON)[0])


if __name__ == "__main__":
    unittest.main()
