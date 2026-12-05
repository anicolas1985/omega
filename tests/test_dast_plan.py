"""Plan DAST desde hallazgos: el parámetro sale de la línea y el hallazgo sin datos queda sin plan."""
import unittest
import urllib.parse

from omega import dast_plan as dp

GET = {"metodo": "GET"}
FORM = {"metodo": "POST", "formulario": True}


def hallazgo(regla="xss-reflejado", path="app/vista.js", line=10, hid="H1"):
    return {"id": hid, "rule": regla, "path": path, "line": line}


def plan_de(linea, ruta, contrato):
    return dp.construir([hallazgo()], lambda p, l: linea, {"app/vista.js": ruta}, {"app/vista.js": contrato})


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

    def test_acceso_anidado_no_se_toma_por_el_parametro_raiz(self):
        # req.query.user.name llega como objeto: probar `user` como string no reproduce esa entrada.
        self.assertEqual(dp.parametros_de_linea("res.send(req.query.user.name)"), [])
        self.assertEqual(dp.parametros_de_linea("req.body.user[name]"), [])

    def test_sin_parametro_no_inventa_uno(self):
        self.assertEqual(dp.parametros_de_linea("const x = 1;"), [])


class Plan(unittest.TestCase):
    def test_hallazgo_con_parametro_y_ruta_get_genera_comprobacion_de_reflexion(self):
        c = plan_de("res.send(req.query.nombre)", "/buscar", GET)["hallazgos"][0]
        self.assertTrue(c["ruta"].startswith("/buscar?nombre="))
        self.assertEqual(c["confirma"]["contiene"], dp.PAYLOAD_XSS)

    def test_parametro_de_cuerpo_viaja_en_post_y_no_en_la_url(self):
        c = plan_de("res.send(req.body.nombre)", "/buscar", FORM)["hallazgos"][0]
        self.assertEqual(c["metodo"], "POST")
        self.assertEqual(c["ruta"], "/buscar")
        self.assertTrue(c["cuerpo"].startswith("nombre="))

    def test_cuerpo_sin_contrato_de_formulario_queda_sin_plan(self):
        # Express con solo express.json(): el handler no lee formularios, así que no se arma el POST.
        plan = plan_de("res.send(req.body.nombre)", "/buscar", {"metodo": "POST"})
        self.assertEqual(plan["hallazgos"], [])
        self.assertIn("formulario", plan["sin_plan"][0]["sin_plan"])

    def test_parametro_de_consulta_en_ruta_post_queda_sin_plan(self):
        # Un POST-only que lee query daría 405 con un GET: no se asume el método.
        plan = plan_de("return request.args.get('q')", "/echo", {"metodo": "POST"})
        self.assertEqual(plan["hallazgos"], [])
        self.assertIn("no es GET", plan["sin_plan"][0]["sin_plan"])

    def test_metodo_desconocido_queda_sin_plan(self):
        plan = plan_de("res.send(req.query.q)", "/echo", {})
        self.assertEqual(plan["hallazgos"], [])
        self.assertIn("método", plan["sin_plan"][0]["sin_plan"])

    def test_parametro_de_ruta_queda_sin_plan(self):
        plan = plan_de("res.send(req.params.id)", "/x", GET)
        self.assertEqual(plan["hallazgos"], [])
        self.assertIn("ruta", plan["sin_plan"][0]["sin_plan"])

    def test_la_query_existente_se_conserva(self):
        ruta = plan_de("res.send(req.query.q)", "/echo?lang=es", GET)["hallazgos"][0]["ruta"]
        self.assertEqual(ruta.split("?")[1].split("&")[0], "lang=es")
        self.assertIn("&q=", ruta)

    def test_reemplaza_el_parametro_probado_si_ya_esta_en_la_ruta(self):
        # Flask devuelve el primer valor: sin reemplazo, `q=baseline` taparía el payload.
        ruta = plan_de("return request.args.get('q')", "/echo?q=baseline&lang=es", GET)["hallazgos"][0]["ruta"]
        self.assertNotIn("baseline", ruta)
        self.assertEqual(ruta.count("q="), 1)
        self.assertIn("lang=es", ruta)
        self.assertTrue(ruta.endswith(urllib.parse.quote(dp.PAYLOAD_XSS, safe="")))

    def test_codifica_el_nombre_del_parametro(self):
        ruta = plan_de("return request.args.get('a&b')", "/echo", GET)["hallazgos"][0]["ruta"]
        self.assertTrue(ruta.startswith("/echo?a%26b="))
        cuerpo = plan_de("return request.form.get('a&b')", "/echo", FORM)["hallazgos"][0]["cuerpo"]
        self.assertTrue(cuerpo.startswith("a%26b="))

    def test_no_exige_un_codigo_http_concreto(self):
        c = plan_de("res.send(req.query.q)", "/x", GET)["hallazgos"][0]
        self.assertNotIn("estado", c["confirma"])

    def test_sin_ruta_queda_sin_plan_con_motivo(self):
        plan = dp.construir([hallazgo()], lambda p, l: "res.send(req.query.nombre)", {}, {"app/vista.js": GET})
        self.assertEqual(plan["hallazgos"], [])
        self.assertIn("ruta", plan["sin_plan"][0]["sin_plan"])

    def test_varios_parametros_en_la_linea_quedan_sin_plan(self):
        # escape(req.query.safe) + req.query.raw: probar solo `safe` podría descartar un hallazgo real.
        plan = plan_de("res.send(escape(req.query.safe) + req.query.raw)", "/x", GET)
        self.assertEqual(plan["hallazgos"], [])
        self.assertIn("varios parámetros", plan["sin_plan"][0]["sin_plan"])

    def test_regla_que_no_es_reflexion_no_genera_plan(self):
        plan = dp.construir([hallazgo(regla="sql-injection")], lambda p, l: "req.query.id",
                            {"app/vista.js": "/x"}, {"app/vista.js": GET})
        self.assertEqual(plan["hallazgos"], [])
        self.assertIn("no soportada", plan["sin_plan"][0]["sin_plan"])


if __name__ == "__main__":
    unittest.main()
