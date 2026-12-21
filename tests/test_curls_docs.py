"""Consistencia entre la documentación de las pruebas curl y el código (segunda revisión, punto 7)."""
import re
import unittest
from pathlib import Path

from omega import api

DOCS = Path(__file__).resolve().parents[1] / "docs"


class DocumentacionCurlsTest(unittest.TestCase):
    def test_no_dice_que_una_prueba_que_no_cumple_deja_la_evaluacion_parcial(self):
        texto = (DOCS / "curls-operacion.md").read_text(encoding="utf-8")
        self.assertNotIn("Si alguna prueba no cumple o falla, la evaluación sale parcial", texto)
        self.assertIn("no cambia el estado de la evaluación", texto)

    def test_los_permisos_de_las_rutas_curl_coinciden_con_el_codigo(self):
        diseno = (DOCS / "curls-adhoc-diseno.md").read_text(encoding="utf-8")
        filas = re.findall(r"^\| `GET (/api/(?:evaluations|objetos)/[^`]*curls[^`]*)` \| `(\w+)`", diseno, re.M)
        self.assertTrue(filas)
        ids = {"{objeto}": "cat-" + "a" * 20, "{evaluacion}": "ev-" + "a" * 20, "{prueba}": "cu-" + "a" * 20}
        for ruta, permiso in filas:
            ejemplo = ruta.split("?")[0]
            for marca, valor in ids.items():
                ejemplo = ejemplo.replace(marca, valor)
            codigo = [r.acceso for r in api.RUTAS if r.metodo == "GET" and (
                r.patron.fullmatch(ejemplo) if hasattr(r.patron, "fullmatch") else r.patron == ejemplo)]
            self.assertEqual(codigo, [permiso], ruta)
        self.assertNotIn("`ver`", diseno)

    def test_no_promete_un_interruptor_por_prueba_como_si_existiera(self):
        diseno = (DOCS / "curls-adhoc-diseno.md").read_text(encoding="utf-8")
        for linea in diseno.splitlines():
            if "interruptor por prueba" in linea:
                self.assertTrue("no " in linea.lower() or "No " in linea or "no implementado" in linea, linea)


if __name__ == "__main__":
    unittest.main()
