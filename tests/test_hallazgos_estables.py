import unittest

from omega import reporting


def hallazgo(linea, regla="r1", ruta="a.py"):
    return {"id": "x%d" % linea, "engine": "semgrep", "capability": "SAST", "rule": regla,
            "path": ruta, "line": linea}


class IdentidadEstable(unittest.TestCase):
    def test_cambiar_de_linea_conserva_el_id(self):
        antes, despues = [hallazgo(10)], [hallazgo(42)]
        reporting._identidad_estable(antes)
        reporting._identidad_estable(despues)
        self.assertEqual(antes[0]["id"], despues[0]["id"])

    def test_repeticiones_en_el_mismo_archivo_se_distinguen(self):
        lista = [hallazgo(10), hallazgo(30)]
        reporting._identidad_estable(lista)
        self.assertNotEqual(lista[0]["id"], lista[1]["id"])

    def test_otro_archivo_o_regla_cambia_el_id(self):
        lista = [hallazgo(1), hallazgo(1, ruta="b.py"), hallazgo(1, regla="r2")]
        reporting._identidad_estable(lista)
        self.assertEqual(len({f["id"] for f in lista}), 3)


class ControlesFallidos(unittest.TestCase):
    def evaluacion(self, estado, tareas):
        return {"state": estado, "motors": ["checkov", "semgrep"], "tasks": tareas}

    def test_fallo_con_causa_queda_como_hallazgo(self):
        hallazgos = []
        ev = self.evaluacion("partial", [{"motor": "checkov", "stage": "scan", "state": "failed",
                                          "detail": "limit exceeded"}])
        reporting._controles_fallidos(ev, {"semgrep"}, hallazgos)
        self.assertEqual(len(hallazgos), 1)
        self.assertEqual(hallazgos[0]["engine"], "checkov")
        self.assertEqual(hallazgos[0]["severity"], "alta")
        self.assertIn("limit exceeded", hallazgos[0]["message"])

    def test_el_hallazgo_dice_que_funciones_se_pidieron_y_el_codigo_de_salida(self):
        hallazgos = []
        ev = {**self.evaluacion("partial", [{"motor": "checkov", "stage": "scan", "state": "failed",
                                             "detail": "", "exit_code": 2}]),
              "functions": {"checkov": ["Checkov · Dockerfile", "Checkov · Kubernetes"]}}
        reporting._controles_fallidos(ev, {"semgrep"}, hallazgos)
        mensaje = hallazgos[0]["message"]
        self.assertIn("Checkov · Dockerfile; Checkov · Kubernetes", mensaje)
        self.assertIn("código de salida 2", mensaje)

    def test_en_curso_no_es_fallo(self):
        hallazgos = []
        reporting._controles_fallidos(self.evaluacion("running", []), set(), hallazgos)
        self.assertEqual(hallazgos, [])

    def test_terminada_con_tarea_pero_sin_evidencia_es_hallazgo(self):
        hallazgos = []
        ev = self.evaluacion("succeeded", [{"motor": "checkov", "stage": "scan", "state": "succeeded", "detail": ""}])
        reporting._controles_fallidos(ev, {"semgrep"}, hallazgos)
        self.assertEqual([f["engine"] for f in hallazgos], ["checkov"])

    def test_sin_tarea_registrada_no_inventa_hallazgos(self):
        hallazgos = []
        reporting._controles_fallidos(self.evaluacion("succeeded", []), {"semgrep"}, hallazgos)
        self.assertEqual(hallazgos, [])


if __name__ == "__main__":
    unittest.main()
