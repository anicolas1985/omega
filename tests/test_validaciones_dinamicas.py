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
        self.assertEqual(salida["resumen"], dict(dict.fromkeys(vd.ESTADOS, 0), validado=1, descartado=1))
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


class Evidencia(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = patch.object(data, "ROOT", Path(temp.name))
        root.start()
        self.addCleanup(root.stop)
        data.initialize()

    def test_cobertura_historial_y_vacio(self):
        estados = ["validado", "descartado", "no_probado", "inconcluso", "no_aplicable", "error_tecnico"]
        doc = documento(*(resultado(str(i), e) for i, e in enumerate(estados)))
        vd.guardar(EV, doc, actor="ana")
        salida = vd.listar(EV)
        self.assertEqual(salida["resumen"], dict.fromkeys(estados, 1))
        self.assertEqual(salida["cobertura"], {"con_veredicto": 2, "aplicables": 5, "pendientes": 3})
        self.assertEqual(salida["historial"][0]["actor"], "ana")
        self.assertNotIn("fragmento", str(salida["historial"]))
        vd.guardar(EV, documento())
        salida = vd.listar(EV)
        self.assertFalse(salida["resultados"])
        self.assertEqual([r["total"] for r in salida["historial"]], [0, 6])

    def test_rechaza_duplicados_y_motivos_vacios_sin_perder_evidencia(self):
        vd.guardar(EV, documento(resultado("original", "validado")))
        for filas in ([resultado("A", "validado"), resultado("A", "descartado")],
                      [dict(resultado("A", "no_aplicable"), motivo="  ")],
                      [resultado(" ", "inconcluso")]):
            with self.assertRaises(EntradaInvalida):
                vd.guardar(EV, documento(*filas))
        self.assertEqual(vd.listar(EV)["resultados"][0]["hallazgo"], "original")

    def test_migracion_conserva_resultados_anteriores(self):
        import sqlite3
        with sqlite3.connect(":memory:", isolation_level=None) as con:
            with patch.object(migraciones, "MIGRACIONES", migraciones.MIGRACIONES[:7]):
                migraciones.aplicar(con)
            con.execute("INSERT INTO validaciones_dinamicas(id,evaluation_id,hallazgo,estado,registrado_en)"
                        " VALUES('1','ev','H','descartado','2026')")
            migraciones.aplicar(con)
            self.assertEqual(con.execute("SELECT estado,detalle_estado FROM validaciones_dinamicas").fetchone(),
                             ("descartado", None))


if __name__ == "__main__":
    unittest.main()
