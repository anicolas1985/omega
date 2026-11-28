"""Especificación OpenAPI del Core: sale de la tabla de rutas y tiene que coincidir con ella."""
import json
import re
import unittest

import rutas_muestra
from omega import api, openapi


def regex_de(plantilla):
    return re.compile("^" + re.sub(r"\\\{[a-z]+\\\}", "[^/]+", re.escape(plantilla)) + "$")


class EspecificacionOpenApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = openapi.especificacion()

    def test_es_openapi_3_y_serializable(self):
        self.assertEqual(self.spec["openapi"], "3.0.3")
        json.dumps(self.spec, ensure_ascii=False)

    def test_toda_ruta_de_la_api_esta_documentada_con_resumen(self):
        for r in api.RUTAS:
            camino, _ = openapi.plantilla(r.patron)
            if not openapi.es_de_la_api(camino):
                continue
            self.assertTrue(r.resumen, (r.metodo, camino))
            operacion = self.spec["paths"][camino][r.metodo.lower()]
            self.assertEqual((operacion["summary"], operacion["x-omega-acceso"]), (r.resumen, r.acceso))

    def test_la_interfaz_no_se_documenta(self):
        for camino in self.spec["paths"]:
            self.assertTrue(openapi.es_de_la_api(camino), camino)

    def test_cada_muestra_cae_en_la_operacion_de_su_ruta(self):
        plantillas = [(regex_de(c), c) for c in self.spec["paths"]]
        for metodo, ruta in rutas_muestra.MUESTRAS:
            encontrada, _ = api.buscar(metodo, ruta)
            if encontrada is None or not openapi.es_de_la_api(openapi.plantilla(encontrada.patron)[0]):
                continue
            caminos = [c for rx, c in plantillas if rx.fullmatch(ruta) and metodo.lower() in self.spec["paths"][c]]
            self.assertIn(openapi.plantilla(encontrada.patron)[0], caminos, (metodo, ruta))

    def test_parametros_de_ruta_coinciden_con_la_plantilla(self):
        for camino, metodos in self.spec["paths"].items():
            en_plantilla = re.findall(r"\{([a-z]+)\}", camino)
            for operacion in metodos.values():
                de_ruta = [p["name"] for p in operacion.get("parameters", []) if p["in"] == "path"]
                self.assertEqual(en_plantilla, de_ruta, camino)

    def test_seguridad_y_roles_declarados_segun_el_acceso(self):
        esquemas = set(self.spec["components"]["securitySchemes"])
        for camino, metodos in self.spec["paths"].items():
            for metodo, operacion in metodos.items():
                acceso = operacion["x-omega-acceso"]
                usados = {k for requisito in operacion["security"] for k in requisito}
                self.assertLessEqual(usados, esquemas)
                if metodo == "post" and acceso != api.INTERNO:
                    self.assertTrue(all("csrf" in requisito for requisito in operacion["security"]), camino)
                if acceso not in (api.PUBLICO, api.INTERNO, api.CI_O_LEER):
                    roles = ", ".join(openapi.roles_con(acceso))
                    self.assertIn(f"«{acceso}» (roles: {roles})", operacion["description"], camino)
                if acceso == api.PUBLICO and metodo == "get":
                    self.assertEqual(operacion["security"], [], camino)

    def test_los_parametros_de_consulta_que_lee_el_codigo_estan_declarados(self):
        import inspect
        from omega.web import findings_search

        def leidos(fuente):
            # Lo que el código lee de la URL: query.get("x"), los «for k in (...) if query.get(k)» y los pares
            # («x», campo) que se comparan contra query[k].
            nombres = set(re.findall(r'query\.get\("([a-z]+)"', fuente))
            for grupo in re.findall(r'for k in \(([^)]*)\) if query', fuente):
                nombres |= set(re.findall(r'"([a-z]+)"', grupo))
            for bloque in re.findall(r'for k, field in \(((?:\s*\("[a-z]+",\s*"[a-z]+"\),?)+)\)', fuente):
                nombres |= set(re.findall(r'\("([a-z]+)",', bloque))
            return nombres

        for r in api.RUTAS:
            fuente = inspect.getsource(r.atender)
            if r.atender is api.Handler._buscar_hallazgos:
                fuente += inspect.getsource(findings_search.search)
            declarados = {c.partition("=")[0] for c in r.consulta}
            self.assertLessEqual(leidos(fuente), declarados, (r.metodo, r.patron))
        busqueda = self.spec["paths"]["/api/v3/findings-search"]["get"]["parameters"]
        ids = next(x for x in busqueda if x["name"] == "ids")
        self.assertEqual((ids["schema"]["type"], ids["explode"]), ("array", True))
        self.assertIn("Evaluaciones", ids["description"])

    def test_la_especificacion_no_es_publica(self):
        operacion = self.spec["paths"]["/api/openapi.json"]["get"]
        self.assertEqual(operacion["x-omega-acceso"], "ajustes")
        self.assertEqual(openapi.roles_con("ajustes"), ["admin"])


if __name__ == "__main__":
    unittest.main()
