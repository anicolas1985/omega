"""Informe ejecutivo: severidad rotulada, tendencia, plazos vencidos destacados y herramientas plegadas."""
import sys
import unittest
from pathlib import Path

from omega import reporting

sys.path.insert(0, str(Path(__file__).parent))
from test_informes_legibles import S3, SAST, item  # noqa: E402
from test_pdf_legible import HERRAMIENTAS, textos  # noqa: E402


def ejecutivo(**extra):
    base = item("ejecutivo", S3 + SAST, **extra)
    base["summary"] = reporting.resumen_ejecutivo(base)
    return base


class Severidad(unittest.TestCase):
    def test_tabla_rotulada_con_total(self):
        html = reporting.as_html(ejecutivo()).decode()
        self.assertIn("<h2>Hallazgos por severidad</h2>", html)
        self.assertIn("<th scope='col'>Severidad</th><th scope='col'>Hallazgos</th>", html)
        self.assertIn("<tr><td><span class='sev sev-alta'>Alta</span></td><td>3</td></tr>", html)
        self.assertIn("<tr><td><span class='sev sev-media'>Media</span></td><td>1</td></tr>", html)
        self.assertIn("<tr><th scope='row'>Total</th><td>4</td></tr>", html)

    def test_sin_hallazgos_no_arma_tabla(self):
        base = item("ejecutivo", [])
        base["summary"] = reporting.resumen_ejecutivo(base)
        html = reporting.as_html(base).decode()
        self.assertIn("Sin hallazgos en lo evaluado.", html)
        self.assertNotIn("Hallazgos por severidad", html)

    def test_pdf_rotula_la_severidad(self):
        lineas = textos(reporting.as_pdf(ejecutivo()))
        i = lineas.index("Hallazgos por severidad")
        self.assertEqual(lineas[i + 1:i + 3], ["Severidad", "Hallazgos"])
        self.assertEqual(lineas[i + 3:i + 9], ["Alta", "3", "Media", "1", "Total", "4"])


class Tendencia(unittest.TestCase):
    def test_hallazgos_nuevos_contra_la_evaluacion_anterior(self):
        casos = {2: "Tendencia: 2 hallazgos nuevos desde la evaluación anterior.",
                 1: "Tendencia: 1 hallazgo nuevo desde la evaluación anterior.",
                 0: "Tendencia: sin hallazgos nuevos desde la evaluación anterior."}
        for nuevos, texto in casos.items():
            base = ejecutivo(previous_evaluation=True, new_findings=nuevos)
            self.assertIn(texto, reporting.as_html(base).decode())
            self.assertIn(texto, textos(reporting.as_pdf(base)))

    def test_sin_evaluacion_anterior_lo_dice(self):
        base = ejecutivo(previous_evaluation=False, new_findings=4)
        texto = "Tendencia: sin evaluación anterior para comparar."
        self.assertIn(texto, reporting.as_html(base).decode())
        self.assertIn(texto, textos(reporting.as_pdf(base)))

    def test_informe_guardado_sin_esos_campos_no_inventa_tendencia(self):
        base = ejecutivo()
        self.assertNotIn("Tendencia", reporting.as_html(base).decode())
        self.assertFalse([t for t in textos(reporting.as_pdf(base)) if t.startswith("Tendencia")])


class Plazos(unittest.TestCase):
    def test_vencidos_destacados_en_html_y_pdf(self):
        base = ejecutivo(plazos={"vencido": 2, "por_vencer": 1, "en_plazo": 3, "exceptuado": 0})
        base["summary"]["plazos"] = base["plazos"]
        html = reporting.as_html(base).decode()
        self.assertIn("<div class='warning'><strong>Plazos vencidos: 2</strong> · por vencer: 1</div>", html)
        self.assertIn("<strong>Plazos de remediación:</strong> Vencido: 2 · Por vencer: 1 · En plazo: 3", html)
        self.assertIn("Plazos vencidos: 2 · por vencer: 1", textos(reporting.as_pdf(base)))

    def test_sin_vencidos_no_hay_alerta(self):
        base = ejecutivo()
        base["summary"]["plazos"] = {"vencido": 0, "por_vencer": 0, "en_plazo": 2, "exceptuado": 0}
        self.assertNotIn("Plazos vencidos", reporting.as_html(base).decode())
        self.assertNotIn("Plazos vencidos", " ".join(textos(reporting.as_pdf(base))))


class Herramientas(unittest.TestCase):
    def test_ejecutivo_pliega_la_tabla(self):
        html = reporting.as_html(ejecutivo(tools=HERRAMIENTAS)).decode()
        self.assertIn("<details><summary>Herramientas y versiones (19)</summary><table>", html)
        self.assertIn("Motor 18", html)
        self.assertLess(html.index("<details><summary>Herramientas"), html.index("<h2>Limitaciones</h2>"))

    def test_tecnico_la_deja_visible(self):
        html = reporting.as_html(item("tecnico", S3, tools=HERRAMIENTAS)).decode()
        self.assertIn("<h2>Herramientas y versiones</h2><table>", html)
        self.assertNotIn("<details><summary>Herramientas", html)


if __name__ == "__main__":
    unittest.main()
