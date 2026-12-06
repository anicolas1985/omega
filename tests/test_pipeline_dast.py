"""Control DAST en la tabla de controles: confirmados cuentan como hallazgos, sin tarea terminada no hay evidencia."""
import unittest

from omega.web import pipeline


class EstadoDast(unittest.TestCase):
    def test_en_curso_mientras_la_evaluacion_o_la_tarea_siguen_activas(self):
        self.assertEqual(pipeline._estado_dast("running", None, [])[0], "running")
        self.assertEqual(pipeline._estado_dast("succeeded", "queued", [])[0], "running")

    def test_confirmados_son_hallazgos(self):
        r = [{"estado": "validado"}, {"estado": "descartado"}]
        self.assertEqual(pipeline._estado_dast("succeeded", "succeeded", r), ("findings", 1, True))

    def test_tarea_terminada_sin_confirmados_es_limpio(self):
        r = [{"estado": "descartado"}, {"estado": "no_probado"}]
        self.assertEqual(pipeline._estado_dast("succeeded", "succeeded", r), ("clear", 0, True))

    def test_sin_tarea_terminada_no_se_declara_limpio(self):
        self.assertEqual(pipeline._estado_dast("succeeded", None, [])[0], "failed")


if __name__ == "__main__":
    unittest.main()
