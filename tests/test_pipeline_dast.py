"""Control DAST en la tabla de controles: confirmados cuentan como hallazgos, sin tarea terminada no hay evidencia."""
import unittest

from omega.web import pipeline


class EstadoDast(unittest.TestCase):
    def test_en_curso_mientras_la_evaluacion_o_la_tarea_siguen_activas(self):
        self.assertEqual(pipeline._estado_dast("running", None, None, [])[0], "running")
        self.assertEqual(pipeline._estado_dast("succeeded", "queued", None, [])[0], "running")

    def test_confirmados_son_hallazgos(self):
        r = [{"estado": "validado"}, {"estado": "descartado"}]
        self.assertEqual(pipeline._estado_dast("succeeded", "succeeded", "succeeded", r), ("findings", 1, True))

    def test_tarea_terminada_sin_confirmados_es_limpio(self):
        r = [{"estado": "descartado"}, {"estado": "no_probado"}]
        self.assertEqual(pipeline._estado_dast("succeeded", "succeeded", "succeeded", r), ("clear", 0, True))

    def test_sin_tarea_terminada_no_se_declara_limpio(self):
        self.assertEqual(pipeline._estado_dast("succeeded", None, None, [])[0], "failed")

    def test_recoleccion_fallida_no_es_limpio(self):
        # Codex P1: el scan terminó pero collect falló; la evidencia nunca llegó al Core.
        self.assertEqual(pipeline._estado_dast("succeeded", "succeeded", "failed", [])[0], "failed")

    def test_recoleccion_en_curso_es_en_curso(self):
        self.assertEqual(pipeline._estado_dast("succeeded", "succeeded", "running", [])[0], "running")

    def test_con_confirmados_no_depende_de_la_recoleccion(self):
        self.assertEqual(pipeline._estado_dast("succeeded", "succeeded", None, [{"estado": "validado"}])[0], "findings")


if __name__ == "__main__":
    unittest.main()
