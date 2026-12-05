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
                self.assertEqual([n for n, _ in dp.parametros_de_linea(linea)], esperado)

    def test_el_origen_distingue_query_de_cuerpo(self):
        self.assertEqual(dp.parametros_de_linea("req.body.nombre"), [("nombre", "cuerpo")])
        self.assertEqual(dp.parametros_de_linea("$_POST['x']"), [("x", "cuerpo")])
        self.assertEqual(dp.parametros_de_linea("req.params.id"), [("id", "ruta")])

    def test_sin_parametro_no_inventa_uno(self):
        self.assertEqual(dp.parametros_de_linea("const x = 1;"), [])


class Plan(unittest.TestCase):
    def test_hallazgo_con_parametro_y_ruta_genera_comprobacion_de_reflexion(self):
        plan = dp.construir([hallazgo()], lambda p, l: "res.send(req.query.nombre)", {"app/vista.js": "/buscar"})
        self.assertEqual(len(plan["hallazgos"]), 1)
        c = plan["hallazgos"][0]
        self.assertTrue(c["ruta"].startswith("/buscar?nombre="))
        self.assertEqual(c["confirma"]["contiene"], dp.PAYLOAD_XSS)

    def test_parametro_de_cuerpo_viaja_en_post_y_no_en_la_url(self):
        plan = dp.construir([hallazgo()], lambda p, l: "res.send(req.body.nombre)", {"app/vista.js": "/buscar"})
        c = plan["hallazgos"][0]
        self.assertEqual(c["metodo"], "POST")
        self.assertEqual(c["ruta"], "/buscar")
        self.assertTrue(c["cuerpo"].startswith("nombre="))

    def test_parametro_de_ruta_queda_sin_plan(self):
        plan = dp.construir([hallazgo()], lambda p, l: "res.send(req.params.id)", {"app/vista.js": "/x"})
        self.assertEqual(plan["hallazgos"], [])
        self.assertIn("ruta", plan["sin_plan"][0]["sin_plan"])

    def test_la_query_existente_se_conserva(self):
        plan = dp.construir([hallazgo()], lambda p, l: "res.send(req.query.q)", {"app/vista.js": "/echo?lang=es"})
        self.assertEqual(plan["hallazgos"][0]["ruta"].split("?")[1].split("&")[0], "lang=es")
        self.assertIn("&q=", plan["hallazgos"][0]["ruta"])

    def test_no_exige_un_codigo_http_concreto(self):
        plan = dp.construir([hallazgo()], lambda p, l: "res.send(req.query.q)", {"app/vista.js": "/x"})
        self.assertNotIn("estado", plan["hallazgos"][0]["confirma"])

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
