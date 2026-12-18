"""La interfaz del entorno de desarrollo se marca como OMEGA DESA; producción queda igual."""
import unittest
from pathlib import Path

from omega import api, config

HOME = (Path(api.__file__).resolve().parent / "web" / "home.html").read_text(encoding="utf-8")
CSS = (Path(api.__file__).resolve().parent / "web" / "style.css").read_text(encoding="utf-8")


class EntornoDesaTests(unittest.TestCase):
    def test_marca_la_pagina_principal(self):
        html = api.marcar_desa(HOME)
        self.assertIn("<title>OMEGA DESA · ", html)
        self.assertIn('aria-label="OMEGA DESA"', html)
        self.assertIn('<i class="entorno">DESA</i>', html)
        self.assertIn('class="entorno-desa"', html)

    def test_produccion_no_cambia(self):
        self.assertEqual(config.ENTORNO, "produccion")
        self.assertNotIn("DESA", HOME)
        self.assertNotIn("entorno-desa", HOME)

    def test_los_estilos_existen_y_solo_aplican_con_la_clase(self):
        self.assertIn(".entorno-desa .omega-bar", CSS)
        self.assertIn(".omega-brand i.entorno", CSS)

    def test_no_se_agregan_scripts_ni_estilos_en_linea(self):
        # La CSP de la página no admite estilos ni scripts en línea: la marca usa solo style.css.
        html = api.marcar_desa(HOME)
        self.assertEqual(html.count("<style"), HOME.count("<style"))
        self.assertEqual(html.count("<script"), HOME.count("<script"))


if __name__ == "__main__":
    unittest.main()
