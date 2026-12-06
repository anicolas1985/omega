"""Stack, rutas HTTP y mapa hacia el plan DAST: solo texto, sin ejecutar nada."""
import unittest

from omega import dast_plan as dp
from omega import dast_rutas as dr


class Stack(unittest.TestCase):
    def test_detecta_el_stack_por_sus_archivos(self):
        self.assertEqual(dr.detectar_stack(["src/x.js", "package.json"]), "node")
        self.assertEqual(dr.detectar_stack(["pom.xml", "src/App.java"]), "java")
        self.assertEqual(dr.detectar_stack(["app/requirements.txt"]), "python")
        self.assertIsNone(dr.detectar_stack(["README.md"]))

    def test_arranque_sugerido_solo_para_stacks_conocidos(self):
        self.assertEqual(dr.arranque_sugerido("node"), ["npm", "start"])
        self.assertIsNone(dr.arranque_sugerido(None))


class Rutas(unittest.TestCase):
    def test_express_get_y_post_con_formulario_solo_si_hay_urlencoded(self):
        texto = "app.use(express.urlencoded({extended: true}));\napp.post('/buscar', h);"
        self.assertEqual(dr.rutas_de_archivo(texto),
                         [{"metodo": "POST", "ruta": "/buscar", "formulario": True}])
        solo_json = "app.use(express.json());\napp.post('/buscar', h);"
        self.assertFalse(dr.rutas_de_archivo(solo_json)[0]["formulario"])

    def test_flask_respeta_methods_y_default_get(self):
        texto = "@app.route('/eco')\ndef eco(): pass\n@app.route('/x', methods=['POST'])\ndef x(): pass"
        rutas = dr.rutas_de_archivo(texto)
        self.assertEqual([(r["metodo"], r["ruta"]) for r in rutas], [("GET", "/eco"), ("POST", "/x")])

    def test_spring_mapping(self):
        texto = '@PostMapping(value = "/login")\npublic String x() {}'
        self.assertEqual(dr.rutas_de_archivo(texto), [{"metodo": "POST", "ruta": "/login", "formulario": True}])


class Mapa(unittest.TestCase):
    def test_solo_mapea_archivos_con_una_ruta(self):
        fuentes = {
            "src/eco.js": "app.get('/eco', h);",
            "src/varias.js": "app.get('/a', h);\napp.get('/b', h);",
        }
        rutas, contratos = dr.mapa_de_rutas(fuentes)
        self.assertEqual(rutas, {"src/eco.js": "/eco"})
        self.assertEqual(contratos["src/eco.js"], {"metodo": "GET", "formulario": False})
        self.assertNotIn("src/varias.js", rutas)

    def test_el_mapa_alimenta_el_plan_sin_inventar_rutas(self):
        fuentes = {"src/eco.js": "app.post('/buscar', h);\napp.use(express.urlencoded());",
                   "src/varias.js": "app.get('/a', h);\napp.get('/b', h);"}
        rutas, contratos = dr.mapa_de_rutas(fuentes)
        hallazgos = [{"id": "H1", "rule": "xss-reflejado", "path": "src/eco.js", "line": 1},
                     {"id": "H2", "rule": "xss-reflejado", "path": "src/varias.js", "line": 1}]
        plan = dp.construir(hallazgos, lambda p, l: "res.send(req.body.nombre)", rutas, contratos)
        self.assertEqual(plan["hallazgos"][0]["metodo"], "POST")
        self.assertEqual(plan["hallazgos"][0]["ruta"], "/buscar")
        self.assertEqual([s["hallazgo"] for s in plan["sin_plan"]], ["H2"])


if __name__ == "__main__":
    unittest.main()
