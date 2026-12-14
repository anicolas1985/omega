"""Informe y lista de hallazgos: veredicto DAST por hallazgo, consolidación y escape del texto."""
import unittest

from omega.web.informe import informe_completo as ic
from omega.web.informe.modelo import Hallazgo


def hallazgo(herramientas=("semgrep",), regla="omega-xss", archivo="src/eco.js", linea=3):
    return Hallazgo(tipo="sast", regla=regla, titulo="XSS", severidad="alta",
                    herramientas=tuple(herramientas), archivo=archivo, linea=linea)


def validacion(estado, regla="omega-xss", archivo="src/eco.js", linea=3, motivo=""):
    return {"hallazgo": f"{regla}#0", "regla": regla, "estado": estado, "archivo": archivo,
            "linea": linea, "motivo": motivo, "ruta": "/buscar"}


class Veredictos(unittest.TestCase):
    def test_cruza_por_archivo_linea_y_regla(self):
        v = ic._veredictos({"resultados": [validacion("validado")]})
        self.assertEqual(ic._marca_dast(hallazgo(), v).count("Confirmado por DAST"), 1)

    def test_otra_linea_no_recibe_el_veredicto(self):
        v = ic._veredictos({"resultados": [validacion("validado", linea=9)]})
        self.assertNotIn("DAST", ic._marca_dast(hallazgo(), v))

    def test_descartado_y_no_probado_se_marcan_distinto(self):
        self.assertIn("Descartado por DAST", ic._marca_dast(hallazgo(), ic._veredictos({"resultados": [validacion("descartado")]})))
        self.assertIn("No probado por DAST", ic._marca_dast(hallazgo(), ic._veredictos({"resultados": [validacion("no_probado")]})))

    def test_consolidado_de_varias_herramientas_se_informa(self):
        marca = ic._marca_dast(hallazgo(herramientas=("semgrep", "bearer")), {})
        self.assertIn("Consolidado: 2 herramientas", marca)
        self.assertNotIn("Consolidado", ic._marca_dast(hallazgo(), {}))

    def test_motivo_y_ruta_se_escapan(self):
        html = ic._dast_html({"resultados": [dict(validacion("descartado", motivo="<script>x</script>"))],
                              "resumen": {"validado": 0, "descartado": 1, "no_probado": 0}})
        self.assertNotIn("<script>x", html)
        self.assertIn("&lt;script&gt;", html)

    def test_estados_y_origen_sin_atribuir_una_ejecucion(self):
        for estado, texto in [("inconcluso", "Inconcluso"), ("error_tecnico", "Error técnico"),
                              ("no_aplicable", "No aplicable")]:
            doc = {"resultados": [validacion(estado)], "historial": [{"origen": "api", "actor": "<actor>"}]}
            html = ic._dast_html(doc)
            self.assertIn(texto, html)
            self.assertIn("&lt;actor&gt;", html)
            marca = ic._marca_dast(hallazgo(), ic._veredictos(doc))
            self.assertIn("Importación", marca)
            self.assertNotIn("contenedor", marca)

    def test_ubicacion_ambigua_no_sobrescribe_el_veredicto(self):
        filas = [validacion("validado"), dict(validacion("descartado"), hallazgo="omega-xss#1")]
        self.assertFalse(ic._marca_dast(hallazgo(), ic._veredictos({"resultados": filas})))

    def test_sin_validaciones_no_hay_marca(self):
        self.assertEqual(ic._marca_dast(hallazgo(), ic._veredictos(None)), "")


if __name__ == "__main__":
    unittest.main()


class Ubicacion(unittest.TestCase):
    """El archivo y la línea viajan desde el plan hasta el resultado que llega al informe."""

    def test_el_plan_y_los_no_probados_llevan_archivo_y_linea(self):
        import sys
        from pathlib import Path
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ops" / "dast"))
        import arnes
        from omega import dast_plan
        h = {"id": "omega-xss#0", "rule": "omega-xss", "path": "src/eco.js", "line": 3}
        plan = dast_plan.construir([h], lambda a, l: "res.send(req.query.q)", {"src/eco.js": "/buscar"},
                                   {"src/eco.js": {"metodo": "GET", "formulario": False}})
        self.assertEqual(plan["hallazgos"][0]["archivo"], "src/eco.js")
        self.assertEqual(plan["hallazgos"][0]["linea"], 3)
        sin = dast_plan.construir([h], lambda a, l: "return request.args.get('q')", {}, {})
        res = arnes.sin_plan_resultados(sin)
        self.assertEqual((res[0]["archivo"], res[0]["linea"]), ("src/eco.js", 3))

    def test_listar_expone_la_regla_del_hallazgo(self):
        from unittest.mock import patch
        from omega import validaciones_dinamicas as vd
        fila = {"hallazgo": "omega-xss#2", "estado": "validado", "motivo": "", "metodo": "GET", "ruta": "/x",
                "estado_http": 200, "fragmento": "", "imagen": "", "commit_sha": "", "registrado_en": "",
                "archivo": "a.js", "linea": 4}
        class Con:
            def execute(self, sql, *_):
                class Cur:
                    def fetchall(self_inner):
                        return [] if "dast_historial" in sql else [fila]
                return Cur()
            def __enter__(self): return self
            def __exit__(self, *a): return False
        with patch.object(vd.data, "connect", return_value=Con()):
            out = vd.listar("ev-x")
        self.assertEqual(out["resultados"][0]["regla"], "omega-xss")
        self.assertEqual(out["resultados"][0]["archivo"], "a.js")
