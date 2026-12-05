"""Plan DAST desde hallazgos: el parámetro sale de la línea y el hallazgo sin datos queda sin plan."""
import unittest

from omega import dast_plan as dp


def hallazgo(regla="xss-reflejado", path="app/vista.js", line=10, hid="H1"):
    return {"id": hid, "rule": regla, "path": path, "line": line}


class Parametros(unittest.TestCase):
    def test_reconoce_los_frameworks_comunes(self):
        casos = {
            "res.send(req.query.nombre)": ["nombre"],
            "return request.args.get('busqueda')": ["busqueda"],
            "String x = request.getParameter(\"q\");": ["q"],
            "echo $_GET['usuario'];": ["usuario"],
            "@RequestParam(value = \"ciudad\") String c": ["ciudad"],
        }
        for linea, esperado in casos.items():
            with self.subTest(linea=linea):
                self.assertEqual(dp.parametros_de_linea(linea), esperado)

    def test_sin_parametro_no_inventa_uno(self):
        self.assertEqual(dp.parametros_de_linea("const x = 1;"), [])


class Plan(unittest.TestCase):
    def test_hallazgo_con_parametro_y_ruta_genera_comprobacion_de_reflexion(self):
        plan = dp.construir([hallazgo()], lambda p, l: "res.send(req.query.nombre)", {"app/vista.js": "/buscar"})
        self.assertEqual(len(plan["hallazgos"]), 1)
        c = plan["hallazgos"][0]
        self.assertTrue(c["ruta"].startswith("/buscar?nombre="))
        self.assertEqual(c["confirma"]["contiene"], dp.PAYLOAD_XSS)

    def test_sin_ruta_queda_sin_plan_con_motivo(self):
        plan = dp.construir([hallazgo()], lambda p, l: "res.send(req.query.nombre)", {})
        self.assertEqual(plan["hallazgos"], [])
        self.assertIn("ruta", plan["sin_plan"][0]["sin_plan"])

    def test_regla_que_no_es_reflexion_no_genera_plan(self):
        plan = dp.construir([hallazgo(regla="sql-injection")], lambda p, l: "req.query.id", {"app/vista.js": "/x"})
        self.assertEqual(plan["hallazgos"], [])
        self.assertIn("no soportada", plan["sin_plan"][0]["sin_plan"])


if __name__ == "__main__":
    unittest.main()
