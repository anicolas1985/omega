"""Criterios de aceptación: catálogo de aserciones, combinadores, rutas JSON y regex acotadas."""
import threading
import time
import unittest

from omega.curls import criterios as C
from omega.curls.cliente import Respuesta

from curls_servidor import ServidorBase


def evaluar(criterio, respuesta, **kw):
    return C.evaluar(criterio, respuesta, **kw)


def respuesta_falsa(cuerpo=b"", estado=200, cabeceras=(), **kw):
    return Respuesta(estado=estado, razon="", cabeceras=list(cabeceras), cuerpo=cuerpo, truncado=False,
                     url_final="http://a/x", **kw)


class CatalogoTest(ServidorBase):
    def ok(self, ruta, criterio, **kw):
        r = evaluar(criterio, self.pedir(ruta), **kw)
        self.assertTrue(r["cumplida"], r)
        return r

    def falla(self, ruta, criterio, **kw):
        r = evaluar(criterio, self.pedir(ruta), **kw)
        self.assertFalse(r["cumplida"], r)
        return r

    def test_estado_igual_lista_rango_y_clase(self):
        self.ok("/json", {"tipo": "estado", "igual": 200})
        self.ok("/json", {"tipo": "estado", "en": [200, 204]})
        self.ok("/json", {"tipo": "estado", "entre": [200, 299]})
        self.ok("/json", {"tipo": "estado", "clase": "2xx"})
        self.ok("/json", {"tipo": "estado", "clase": ["4xx", "2xx"]})
        r = self.falla("/json", {"tipo": "estado", "igual": 404})
        self.assertEqual((r["esperado"], r["obtenido"]), ("estado 404", "200"))
        self.falla("/nada", {"tipo": "estado", "clase": "2xx"})

    def test_cabeceras(self):
        self.ok("/json", {"tipo": "cabecera_presente", "nombre": "x-powered-by"})
        self.ok("/json", {"tipo": "cabecera_ausente", "nombre": "Server-Timing"})
        self.falla("/json", {"tipo": "cabecera_ausente", "nombre": "X-Powered-By"})
        self.ok("/json", {"tipo": "cabecera_valor", "nombre": "Set-Cookie", "contiene": "httponly"})
        self.falla("/json", {"tipo": "cabecera_valor", "nombre": "Set-Cookie", "contiene": "httponly",
                             "distinguir_mayusculas": True})
        self.ok("/json", {"tipo": "cabecera_valor", "nombre": "X-Powered-By", "igual": "OMEGA"})
        self.ok("/json", {"tipo": "cabecera_valor", "nombre": "Content-Type", "regex": r"^application/js\w+"})
        r = self.falla("/json", {"tipo": "cabecera_valor", "nombre": "X-No-Esta", "igual": "a"})
        self.assertIn("no está", r["motivo"])

    def test_cuerpo(self):
        self.ok("/json", {"tipo": "cuerpo", "contiene": "Hola mundo"})
        self.ok("/json", {"tipo": "cuerpo", "no_contiene": "password"})
        self.falla("/json", {"tipo": "cuerpo", "contiene": "hola mundo"})
        self.ok("/json", {"tipo": "cuerpo", "contiene": "hola mundo", "distinguir_mayusculas": False})
        self.ok("/json", {"tipo": "cuerpo", "regex": r'"n":\s*5'})
        self.ok("/nada", {"tipo": "cuerpo", "igual": "no"})

    def test_json_rutas_indices_y_filtros(self):
        self.ok("/json", {"tipo": "json", "ruta": "$.data.n", "igual": 5})
        self.ok("/json", {"tipo": "json", "ruta": "$.data.items[0].rol", "igual": "admin"})
        self.ok("/json", {"tipo": "json", "ruta": "$.data.items[-1].id", "igual": 2})
        self.ok("/json", {"tipo": "json", "ruta": '$["data"]["texto"]', "igual": "Hola mundo"})
        self.ok("/json", {"tipo": "json", "ruta": "$.data.items[?(@.rol == 'user')].edad", "igual": 20})
        self.ok("/json", {"tipo": "json", "ruta": "$.data.items[?(@.edad >= 30)].id", "igual": 1})
        self.ok("/json", {"tipo": "json", "ruta": "$.data.items[*].edad", "mayor": 10})
        self.falla("/json", {"tipo": "json", "ruta": "$.data.items[*].edad", "mayor": 25})
        self.ok("/json", {"tipo": "json", "ruta": "$.data.items[*].edad", "mayor": 25, "cualquiera": True})

    def test_json_operaciones(self):
        for a in ({"ruta": "$.data.n", "distinto": 6}, {"ruta": "$.data.n", "mayor_igual": 5},
                  {"ruta": "$.data.n", "menor": 6}, {"ruta": "$.data.n", "menor_igual": 5},
                  {"ruta": "$.data.ok", "igual": True}, {"ruta": "$.data.ok", "es": "booleano"},
                  {"ruta": "$.data.nulo", "es": "nulo"}, {"ruta": "$.data.n", "es": "entero"},
                  {"ruta": "$.data.n", "es": "numero"}, {"ruta": "$.data", "es": "objeto"},
                  {"ruta": "$.lista", "es": "lista"}, {"ruta": "$.lista", "longitud": 3},
                  {"ruta": "$.lista", "longitud": {"mayor": 2, "menor": 4}}, {"ruta": "$.lista", "contiene": 2},
                  {"ruta": "$.data.texto", "contiene": "mundo"}, {"ruta": "$.data.texto", "longitud": 10},
                  {"ruta": "$.data.texto", "regex": "^Hola"}, {"ruta": "$.data.nada", "existe": False},
                  {"ruta": "$.data.n", "existe": True}, {"ruta": "$.data", "contiene": "n"}):
            self.ok("/json", dict(a, tipo="json"))

    def test_json_no_mezcla_tipos(self):
        self.falla("/json", {"tipo": "json", "ruta": "$.data.ok", "igual": 1})
        self.falla("/json", {"tipo": "json", "ruta": "$.data.n", "igual": "5"})
        self.falla("/json", {"tipo": "json", "ruta": "$.data.n", "es": "cadena"})
        r = self.falla("/json", {"tipo": "json", "ruta": "$.data.nada", "igual": 1})
        self.assertIn("no se encontró", r["motivo"])
        r = self.falla("/xss", {"tipo": "json", "ruta": "$.a", "igual": 1})
        self.assertIn("no es JSON", r["motivo"])

    def test_tiempo_tamano_y_redireccion(self):
        self.ok("/json", {"tipo": "tiempo_maximo", "ms": 5000})
        self.falla("/json", {"tipo": "tiempo_maximo", "ms": 0})
        self.ok("/json", {"tipo": "tamano_maximo", "bytes": 10000})
        self.falla("/json", {"tipo": "tamano_maximo", "bytes": 10})
        self.ok("/redir", {"tipo": "redireccion", "destino": self.url("/json"), "estado": 302})
        self.ok("/redir", {"tipo": "redireccion", "host": "127.0.0.1"})
        self.falla("/redir", {"tipo": "redireccion", "host": "otro.com"})
        r = self.falla("/json", {"tipo": "redireccion", "host": "127.0.0.1"})
        self.assertIn("no redirige", r["motivo"])

    def test_redireccion_seguida_termina_en_destino(self):
        from omega.curls.analizador import analizar
        from omega.curls.cliente import ejecutar
        pedido = analizar(f"curl -L {self.url('/redir')}")["pedidos"][0]
        resp = ejecutar(pedido, [self.host])
        self.assertTrue(evaluar({"tipo": "redireccion", "destino": self.url("/json")}, resp)["cumplida"])

    def test_negativas(self):
        self.ok("/json", {"tipo": "estado", "igual": 404, "negar": True})
        r = self.falla("/json", {"tipo": "estado", "igual": 200, "negar": True})
        self.assertEqual(r["esperado"], "no: estado 200")
        self.ok("/json", {"tipo": "json", "ruta": "$.data.n", "igual": 9, "negar": True})

    def test_combinadores_anidados_y_informe_de_cual_fallo(self):
        criterio = {"tipo": "todas", "de": [
            {"tipo": "estado", "igual": 200, "descripcion": "Responde 200"},
            {"tipo": "alguna", "de": [{"tipo": "estado", "igual": 500},
                                       {"tipo": "json", "ruta": "$.data.n", "igual": 5, "descripcion": "n vale 5"}]},
            {"tipo": "ninguna", "de": [{"tipo": "cuerpo", "contiene": "password"}]},
        ]}
        r = self.ok("/json", criterio)
        self.assertEqual(len(r["hijos"]), 3)
        malo = {"tipo": "todas", "de": [{"tipo": "estado", "igual": 200},
                                         {"tipo": "ninguna", "de": [{"tipo": "cuerpo", "contiene": "Hola",
                                                                      "descripcion": "No dice Hola"}]}]}
        r = self.falla("/json", malo)
        self.assertIn("Fallaron: No se cumple ninguna", r["motivo"])
        interno = r["hijos"][1]
        self.assertIn("No dice Hola", interno["motivo"])
        self.assertEqual(interno["hijos"][0]["descripcion"], "No dice Hola")

    def test_descripcion_propia_y_generada(self):
        r = self.ok("/json", {"tipo": "estado", "igual": 200, "descripcion": "El login responde 200"})
        self.assertEqual(r["descripcion"], "El login responde 200")
        self.assertTrue(self.ok("/json", {"tipo": "estado", "igual": 200})["descripcion"])

    def test_sustitucion_de_variables_en_lo_esperado(self):
        sust = lambda t: t.replace("${n}", "5")
        self.ok("/json", {"tipo": "json", "ruta": "$.data.n", "igual": "${n}"}, sustituir=lambda t: t if t != "${n}" else 5)
        self.ok("/json", {"tipo": "cuerpo", "contiene": '"n": ${n}'}, sustituir=sust)

    def test_esperado_y_obtenido_se_tapan_y_truncan(self):
        r = self.falla("/json", {"tipo": "cuerpo", "contiene": "no-esta-aqui-ZZZ"},
                       tapar=lambda t: t.replace("valor-token-123456", "********"))
        self.assertNotIn("valor-token-123456", str(r))
        largo = self.falla("/json", {"tipo": "cuerpo", "igual": "x" * 1000})
        self.assertLessEqual(len(largo["esperado"]), C.MAX_TEXTO_RESULTADO)

    def test_obtenido_de_cabecera_o_ruta_sensible_sale_tapado(self):
        """Antes el valor crudo de una cabecera o campo sensible llegaba a la pantalla y al informe en «obtenido»."""
        for ruta, criterio, secreto in (
                ("/filtra", {"tipo": "json", "ruta": "$.password", "igual": "nada"}, "hunter2-hunter2"),
                ("/filtra", {"tipo": "json", "ruta": "$.anidado.api_key", "igual": "nada"}, "ak-0123456789"),
                ("/filtra", {"tipo": "cabecera_valor", "nombre": "X-Api-Key", "contiene": "no-esta"}, "apikey-ABCDEFGH"),
                ("/json", {"tipo": "json", "ruta": "$.data.token", "igual": "nada"}, "valor-token-123456")):
            with self.subTest(criterio):
                r = self.falla(ruta, criterio)
                self.assertNotIn(secreto, str(r))
                self.assertEqual(r["obtenido"], "********")
        visible = self.falla("/filtra", {"tipo": "json", "ruta": "$.anidado.bien", "igual": "nada"})
        self.assertEqual(visible["obtenido"], '"visible"')
        self.assertEqual(self.falla("/filtra", {"tipo": "cabecera_valor", "nombre": "X-Otro", "contiene": "z"})["obtenido"], "visible")


class ValidacionTest(unittest.TestCase):
    def errores(self, criterio):
        return C.validar(criterio)

    def test_valido(self):
        self.assertEqual(self.errores({"tipo": "estado", "clase": "2xx"}), [])

    def test_claves_desconocidas_con_ruta(self):
        e = self.errores({"tipo": "todas", "de": [{"tipo": "estado", "igual": 200}, {"tipo": "estado", "igaul": 1}]})
        self.assertTrue(any("criterio.de[1].igaul: clave desconocida" in x for x in e), e)

    def test_tipos_y_parametros(self):
        self.assertTrue(self.errores({"tipo": "inventado"}))
        self.assertTrue(self.errores({"tipo": "estado"}))  # falta una forma
        self.assertTrue(self.errores({"tipo": "estado", "igual": 200, "en": [200]}))
        self.assertTrue(self.errores({"tipo": "estado", "igual": 99}))
        self.assertTrue(self.errores({"tipo": "estado", "clase": "9xx"}))
        self.assertTrue(self.errores({"tipo": "json", "ruta": "data.x", "existe": True}))
        self.assertTrue(self.errores({"tipo": "json", "ruta": "$.a", "es": "cosa"}))
        self.assertTrue(self.errores({"tipo": "json", "ruta": "$.a[?(@.x ~ 1)]", "existe": True}))
        self.assertTrue(self.errores({"tipo": "cuerpo", "regex": "(a+)+"}))
        self.assertTrue(self.errores({"tipo": "todas", "de": []}))
        self.assertTrue(self.errores("texto"))

    def test_no_hay_eval_ni_expresiones(self):
        self.assertTrue(self.errores({"tipo": "json", "ruta": "$.a[?(@.x == __import__('os'))]", "existe": True}))
        self.assertTrue(self.errores({"tipo": "json", "ruta": "$.a.b()", "existe": True}))
        self.assertTrue(self.errores({"tipo": "estado", "igual": "__import__('os')"}))

    def test_limites_de_anidado_y_cantidad(self):
        hoja = {"tipo": "estado", "igual": 200}
        c = hoja
        for _ in range(C.MAX_NIVELES + 1):
            c = {"tipo": "todas", "de": [c]}
        self.assertTrue(any("niveles" in x for x in self.errores(c)))
        ok = {"tipo": "todas", "de": [{"tipo": "alguna", "de": [{"tipo": "ninguna", "de": [hoja]}]}]}
        self.assertEqual(self.errores(ok), [])
        muchas = {"tipo": "todas", "de": [hoja] * (C.MAX_ASERCIONES + 1)}
        self.assertTrue(any("aserciones" in x for x in self.errores(muchas)))

    def test_evaluar_rechaza_un_criterio_invalido(self):
        with self.assertRaises(C.ErrorCriterio):
            C.evaluar({"tipo": "estado"}, respuesta_falsa())


class RegexAcotadaTest(unittest.TestCase):
    def test_rechaza_patrones_peligrosos(self):
        for patron in (r"(a+)+$", r"(a*)*b", r"(a|aa)+", r"(\w+\s?)*$", r"(a)\1", r"(?P<x>a)(?P=x)", r"a*a*a*a*b",
                       "a" * 201, "", r"(?(1)a|b)", r"x{1,5000}"):
            self.assertIsNotNone(C.validar_regex(patron), patron)

    def test_acepta_patrones_habituales(self):
        for patron in (r"^req-([0-9a-f]+)$", r'"expira":\s*"([^"]+)"', r"(?i)token=(\w+)", r"(png|jpg)$", r"\d{3}-\d{4}",
                       r"(?P<n>[a-z]+)@(?:ejemplo)\.com", r"a+?b", r"[a-z]*\]"):
            self.assertIsNone(C.validar_regex(patron), patron)

    def test_regex_catastrofica_en_una_asercion_falla_sin_colgar(self):
        resp = respuesta_falsa(b"a" * 60000)
        inicio = time.monotonic()
        with self.assertRaises(C.ErrorCriterio) as ctx:
            evaluar({"tipo": "cuerpo", "regex": r"(a+)+$"}, resp)
        self.assertIn("backtracking", str(ctx.exception))
        with self.assertRaises(C.ErrorRegex):
            C.buscar_regex(r"(a+)+$", "a" * 60000)
        self.assertLess(time.monotonic() - inicio, 1)

    def test_regex_polinomica_se_corta_por_tiempo(self):
        resp = respuesta_falsa(b"a" * 60000)
        inicio = time.monotonic()
        r = evaluar({"tipo": "cuerpo", "regex": r"a*a*b"}, resp)
        self.assertFalse(r["cumplida"])
        self.assertIn("demasiado costosa", r["motivo"])
        self.assertLess(time.monotonic() - inicio, 2)

    def test_en_un_hilo_secundario_se_acota_el_texto(self):
        resultado = {}

        def correr():
            inicio = time.monotonic()
            resultado["r"] = evaluar({"tipo": "cuerpo", "regex": r"a*a*b"}, respuesta_falsa(b"a" * 60000))
            resultado["t"] = time.monotonic() - inicio
        hilo = threading.Thread(target=correr)
        hilo.start()
        hilo.join(5)
        self.assertFalse(hilo.is_alive())
        self.assertFalse(resultado["r"]["cumplida"])
        self.assertIn("demasiado costosa", resultado["r"]["motivo"])
        self.assertLess(resultado["t"], 1)

    def test_la_regex_sana_funciona_en_hilo(self):
        resultado = {}
        hilo = threading.Thread(target=lambda: resultado.update(
            r=evaluar({"tipo": "cuerpo", "regex": r"^hola\s+(\w+)$"}, respuesta_falsa(b"hola mundo"))))
        hilo.start()
        hilo.join(5)
        self.assertTrue(resultado["r"]["cumplida"])


class RutaJsonTest(unittest.TestCase):
    def test_sintaxis(self):
        self.assertEqual(C.evaluar_ruta({"a": [1, 2]}, "$.a[1]"), ([2], False))
        self.assertEqual(C.evaluar_ruta({"a b": 1}, '$["a b"]'), ([1], False))
        self.assertEqual(C.evaluar_ruta([{"x": 1}, {"x": 2}], "$[?(@.x != 1)]"), ([{"x": 2}], True))
        self.assertEqual(C.evaluar_ruta({"a": {"b": [1]}}, "$.a.b[5]"), ([], False))

    def test_rutas_invalidas(self):
        for ruta in ("a", "$.", "$..a", "$[", "$.a[?(@.x)]", "$.a[?(@.x == f())]", "$.a(1)"):
            with self.assertRaises(C.ErrorRuta, msg=ruta):
                C.evaluar_ruta({}, ruta)

    def test_tope_de_nodos(self):
        grande = [list(range(100)) for _ in range(100)]
        with self.assertRaises(C.ErrorRuta):
            C.evaluar_ruta(grande, "$[*][*]")


if __name__ == "__main__":
    unittest.main()
