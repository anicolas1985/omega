"""Resultados DAST por evaluación: guardar reemplaza, validar la forma y leer para la pantalla."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega import data, migraciones
from omega import validaciones_dinamicas as vd
from omega.errores import EntradaInvalida

EV = "ev-" + "a" * 20


def documento(*resultados):
    return {"imagen": "img@sha256:x", "commit": "abc", "resultados": list(resultados)}


def resultado(hallazgo, estado, ruta="/eco", estado_http=200):
    return {"hallazgo": hallazgo, "estado": estado, "motivo": "m", "peticion": {"metodo": "GET", "ruta": ruta},
            "evidencia": {"estado_http": estado_http, "fragmento": "<p>hola</p>"}}


class Almacen(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ruta = Path(self.tmp.name) / "omega.sqlite3"
        self.patch = patch.object(data, "ROOT", Path(self.tmp.name))
        self.patch.start()
        with data.connect() as con:
            migraciones.aplicar(con)

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def test_guarda_y_lee_el_resumen_por_estado(self):
        vd.guardar(EV, documento(resultado("H1", "validado"), resultado("H2", "descartado", "/seguro")))
        salida = vd.listar(EV)
        self.assertEqual(salida["resumen"], {"validado": 1, "descartado": 1, "no_probado": 0})
        self.assertEqual({r["hallazgo"] for r in salida["resultados"]}, {"H1", "H2"})

    def test_una_corrida_nueva_reemplaza_la_anterior(self):
        vd.guardar(EV, documento(resultado("H1", "validado")))
        vd.guardar(EV, documento(resultado("H9", "no_probado")))
        self.assertEqual([r["hallazgo"] for r in vd.listar(EV)["resultados"]], ["H9"])

    def test_rechaza_un_estado_desconocido(self):
        with self.assertRaises(EntradaInvalida):
            vd.guardar(EV, documento(resultado("H1", "quizas")))

    def test_rechaza_una_lista_demasiado_grande(self):
        with self.assertRaises(EntradaInvalida):
            vd.guardar(EV, documento(*[resultado(str(i), "validado") for i in range(vd.MAX_RESULTADOS + 1)]))


if __name__ == "__main__":
    unittest.main()
