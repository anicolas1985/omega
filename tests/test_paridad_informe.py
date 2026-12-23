"""Paridad entre el informe HTML y el PDF: mismas secciones y orden, mismas etiquetas y colores de severidad y misma fecha."""
import re
import sys
import unittest
from pathlib import Path

from omega import pdf, reporting
from omega.web.informe.modelo import ETIQUETA_SEVERIDAD

sys.path.insert(0, str(Path(__file__).parent))
from test_informes_legibles import S3, SAST, item  # noqa: E402
from test_pdf_legible import paginas  # noqa: E402

INVENTARIO = {"parts": [{"nombre": "api", "carpeta": "api", "produccion": True}],
              "endpoints": [{"metodo": "GET", "ruta": "/pagos", "origen": "openapi", "archivo": "openapi.yaml", "linea": 3}],
              "destinations": [], "hygiene": [("README.md", "presente", "sí")], "crypto_files": [], "skipped": 0}
HERRAMIENTA = {"label": "Checkov", "capabilities": ["IaC"], "estado": "ejecutado", "bases": "", "image": "checkov@sha256:ab"}
COMUNES = ["Resumen de la evaluación", "Tipo de hallazgo por prioridad", "Tipo de hallazgo por criticidad",
           "Lo primero a atender", "Cobertura por capacidad", "Hallazgos por prioridad",
           "Partes del repositorio y endpoints", "Partes y servicios", "Contrato OpenAPI y rutas detectadas",
           "Cómo viajan los datos", "Higiene del repositorio", "Archivos de claves y certificados", "Qué actualizar primero",
           "Herramientas y versiones", "Trazabilidad de la evidencia", "Limitaciones"]


def tecnico():
    sca = {"package": "libxml", "installed": "1.0", "fixed": "1.1", "capability": "SCA"}
    return item("tecnico", S3 + SAST + [{**SAST[0], "rule": "CVE-1", "path": "pom.xml", **sca}],
                source_inventory=INVENTARIO, tools=[HERRAMIENTA])


def titulos_html(documento: str) -> list[str]:
    return [t for t in re.findall(r"<h[23][^>]*>(.*?)</h[23]>", documento) if t in COMUNES]


def titulos_pdf(contenido: bytes) -> list[str]:
    return [l[4] for p in paginas(contenido) for l in p if l[0] == "F2" and l[1] == 12 and l[4] in COMUNES]


class Secciones(unittest.TestCase):
    def test_pruebas_http_van_antes_de_los_hallazgos_en_html_y_pdf(self):
        prueba = {"nombre": "login", "veredicto": "passed", "pasos": []}
        base = {**tecnico(), "curls": [prueba]}
        orden = ["Pruebas HTTP ad-hoc", "Hallazgos por prioridad"]
        html = reporting.as_html(base).decode()
        self.assertLess(html.index("<h2>" + orden[0]), html.index(orden[1]))
        titulos = [l[4] for p in paginas(reporting.as_pdf(base)) for l in p if l[0] == "F2" and l[1] == 12 and l[4] in orden]
        self.assertEqual(titulos, orden)

    def test_html_y_pdf_tienen_las_mismas_secciones_en_el_mismo_orden(self):
        base = tecnico()
        en_html = titulos_html(reporting.as_html(base).decode())
        en_pdf = titulos_pdf(reporting.as_pdf(base))
        self.assertEqual(en_html, en_pdf)
        self.assertEqual(set(en_pdf), set(COMUNES))

    def test_el_pdf_declara_la_rama_como_el_html(self):
        base = {**tecnico(), "branch": "release/1.2"}
        self.assertIn("<p>Rama declarada: release/1.2</p>", reporting.as_html(base).decode())
        self.assertIn("Rama declarada: release/1.2", [l[4] for p in paginas(reporting.as_pdf(base)) for l in p])

    def test_tabla_de_herramientas_con_las_mismas_columnas(self):
        base = tecnico()
        html = reporting.as_html(base).decode()
        columnas = re.findall(r"<th scope='col'>(.*?)</th>", html[html.index("Herramientas y versiones"):])[:5]
        lineas = [l for p in paginas(reporting.as_pdf(base)) for l in p]
        cabecera = [l[4] for l in lineas if l[0] == "F2" and l[1] == 8 and l[4] in columnas]
        self.assertEqual(cabecera, columnas)


class Severidad(unittest.TestCase):
    def test_etiquetas_iguales_en_html_pdf_y_vista_v3(self):
        for crudo, etiqueta in ETIQUETA_SEVERIDAD.items():
            self.assertEqual(reporting.sev(crudo), etiqueta)
        self.assertEqual(reporting.sev("informativa"), "Info")

    def test_html_y_pdf_rotulan_con_la_misma_etiqueta(self):
        base = tecnico()
        html = reporting.as_html(base).decode()
        textos = [l[4] for p in paginas(reporting.as_pdf(base)) for l in p]
        for crudo in ("alta", "media"):
            self.assertIn("<span class='sev sev-%s'>%s</span>" % (crudo, reporting.sev(crudo)), html)
            self.assertIn(reporting.sev(crudo), textos)
            self.assertNotIn(crudo, textos)

    def test_el_pdf_pinta_la_severidad_con_el_mismo_color_que_el_html(self):
        css = Path(reporting.__file__).with_name("report.css").read_text(encoding="utf-8")
        for etiqueta, color in pdf.SEV_COLOR.items():
            clase = ".sev-" + etiqueta.lower().replace("í", "i") + "{color:" + color + "}"
            self.assertIn(clase, css)
        contenido = reporting.as_pdf(tecnico()).decode("latin-1")
        rgb = pdf._rgb(pdf.SEV_COLOR["Alta"])
        self.assertRegex(contenido, re.escape(rgb) + r" rg BT /F2 8 Tf \d+ \d+ Td \(Alta\) Tj ET 0 g")

    def test_la_consola_declara_los_mismos_colores_que_el_pdf(self):
        css = (Path(reporting.__file__).parent / "web/style.css").read_text(encoding="utf-8")
        claro = css[css.index(":root{"):css.index(':root[data-theme="dark"]')]
        variable = {"Crítica": "critica", "Alta": "alta", "Media": "media", "Baja": "ok", "Info": "info"}
        for etiqueta, color in pdf.SEV_COLOR.items():
            self.assertIn("--sev-" + variable[etiqueta] + ":" + color, claro)

    def test_solo_la_columna_severidad_se_pinta_en_el_pdf(self):
        hallazgo = {**SAST[0], "title": "Media", "severity": "baja"}
        contenido = reporting.as_pdf(item("tecnico", [hallazgo], source_inventory=INVENTARIO)).decode("latin-1")
        self.assertNotRegex(contenido, re.escape(pdf._rgb(pdf.SEV_COLOR["Media"])) + r" rg BT /F2 8 Tf \d+ \d+ Td \(Media\)")
        self.assertRegex(contenido, re.escape(pdf._rgb(pdf.SEV_COLOR["Baja"])) + r" rg BT /F2 8 Tf \d+ \d+ Td \(Baja\)")


class Fecha(unittest.TestCase):
    def test_una_sola_forma_de_fecha_en_html_clasico_pdf_y_v3(self):
        base = tecnico()
        esperado = reporting.fecha(base["created"])
        self.assertIn(esperado, reporting.as_html(base).decode())
        self.assertTrue(any(esperado in l[4] for p in paginas(reporting.as_pdf(base)) for l in p))
        fuente = (Path(reporting.__file__).parent / "web/informe/informe_completo.py").read_text(encoding="utf-8")
        self.assertNotIn('" UTC"', fuente)


if __name__ == "__main__":
    unittest.main()
