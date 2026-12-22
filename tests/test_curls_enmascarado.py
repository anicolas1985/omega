"""Enmascarado de cabeceras, cuerpos, URL y valores conocidos de las pruebas curl."""
import base64
import html
import json
import re
import time
import unittest
from urllib.parse import quote

from omega.curls.analizador import analizar
from omega.curls.cliente import ejecutar
from omega.curls import captura
from omega.curls.enmascarado import (MAX_VALOR_CABECERA, TAPADO, Enmascarador, cabecera_sensible, clave_sensible,
                                     tapar_linea_total)
from omega.web.informe import estructura

from curls_servidor import ServidorBase


class CabecerasTest(unittest.TestCase):
    def setUp(self):
        self.e = Enmascarador()

    def test_authorization_conserva_el_esquema(self):
        self.assertEqual(self.e.cabecera("Authorization", "Bearer abc.def.ghi"), f"Bearer {TAPADO}")
        self.assertEqual(self.e.cabecera("authorization", "Basic YW5hOmNsYXZl"), f"Basic {TAPADO}")
        self.assertEqual(self.e.cabecera("Authorization", "solo-un-valor"), TAPADO)

    def test_cookie_y_set_cookie(self):
        self.assertEqual(self.e.cabecera("Cookie", "sid=abc123; otra=zzz"), f"sid={TAPADO}; otra={TAPADO}")
        self.assertEqual(self.e.cabecera("Set-Cookie", "sid=abc123; Path=/; HttpOnly; Secure"),
                         f"sid={TAPADO}; Path=/; HttpOnly; Secure")

    def test_otras_cabeceras_sensibles_por_nombre(self):
        for nombre in ("X-Api-Key", "X-Auth-Token", "X-Csrf-Token", "X-Amz-Security-Token", "Proxy-Authorization",
                       "X-Mi-Secreto-Token", "X-Password", "Api-Key"):
            self.assertTrue(cabecera_sensible(nombre), nombre)
        self.assertEqual(self.e.cabecera("X-Api-Key", "abcdef"), TAPADO)
        self.assertFalse(cabecera_sensible("Content-Type"))
        self.assertEqual(self.e.cabecera("Content-Type", "application/json"), "application/json")

    def test_location_con_token_en_la_query(self):
        self.assertEqual(self.e.cabecera("Location", "https://a.com/x?token=abc&b=1"), f"https://a.com/x?token={TAPADO}&b=1")


class UrlTest(unittest.TestCase):
    def test_query_y_usuario(self):
        e = Enmascarador()
        self.assertEqual(e.url("https://a.com/p?api_key=abc&x=1&password=zz"),
                         f"https://a.com/p?api_key={TAPADO}&x=1&password={TAPADO}")
        self.assertEqual(e.url("http://ana:miclave@a.com/p"), f"http://ana:{TAPADO}@a.com/p")
        self.assertEqual(e.url("https://a.com/p?q=hola"), "https://a.com/p?q=hola")


class CuerposTest(unittest.TestCase):
    def setUp(self):
        self.e = Enmascarador()

    def test_json_en_cualquier_nivel(self):
        cuerpo = json.dumps({"password": "hunter2hunter2", "ok": 1, "x": {"api_key": "ak-0123456789",
                             "lista": [{"refresh_token": "rt-98765", "id": 7}], "nombre": "ana"}, "authorization": None})
        texto, _ = self.e.cuerpo(cuerpo)
        datos = json.loads(texto)
        self.assertEqual(datos["password"], TAPADO)
        self.assertEqual(datos["x"]["api_key"], TAPADO)
        self.assertEqual(datos["x"]["lista"][0]["refresh_token"], TAPADO)
        self.assertEqual((datos["ok"], datos["x"]["nombre"], datos["x"]["lista"][0]["id"]), (1, "ana", 7))
        for valor in ("hunter2", "ak-0123", "rt-98765"):
            self.assertNotIn(valor, texto)

    def test_json_con_claves_compuestas(self):
        datos = json.loads(self.e.cuerpo(json.dumps({"newPassword": "x1y2z3w4", "accessToken": "t0k3n-1234"}))[0])
        self.assertEqual(set(datos.values()), {TAPADO})

    def test_formulario(self):
        texto, _ = self.e.cuerpo("usuario=ana&password=hunter2hunter2&token=abc%20def&n=5")
        self.assertEqual(texto, f"usuario=ana&password={TAPADO}&token={TAPADO}&n=5")

    def test_texto_sin_estructura_se_tapa_completo_sin_prefijo(self):
        texto, _ = self.e.cuerpo("hola\npassword=hunter2hunter2\nclave: 'SuperClave-123456'\nfin")
        self.assertNotIn("hunt", texto)
        self.assertNotIn("Supe", texto)
        self.assertIn("hola", texto)
        self.assertIn("fin", texto)
        self.assertEqual(tapar_linea_total("un token largo ABCDEFGHIJKLMNOPQRSTUVWXYZ012345 y ya"),
                         f"un token largo {TAPADO} y ya")

    def test_se_trunca_el_cuerpo(self):
        texto, truncado = self.e.cuerpo("a" * 100, limite=10)
        self.assertEqual((len(texto), truncado), (10, True))

    def test_bytes_invalidos_no_rompen(self):
        texto, _ = self.e.cuerpo(b"\xff\xfe hola")
        self.assertIn("hola", texto)


class CuerpoNoJsonTest(unittest.TestCase):
    def test_secreto_con_salto_de_linea_se_tapa(self):
        e = Enmascarador(["linea-uno\nlinea-dos"])
        texto, _ = e.cuerpo("hola\nlinea-uno\nlinea-dos\nchau")
        self.assertNotIn("linea-uno", texto)
        self.assertNotIn("linea-dos", texto)

    def test_variantes_hex_y_entidades_html(self):
        secreto = "s3creto-ñandú"
        e = Enmascarador([secreto])
        crudo = secreto.encode()
        formas = [crudo.hex(), crudo.hex().upper(), "".join(f"&#{ord(c)};" for c in secreto),
                  "".join(f"&#x{ord(c):x};" for c in secreto), "".join(f"&#x{ord(c):X};" for c in secreto)]
        for forma in formas:
            with self.subTest(forma[:20]):
                texto, _ = e.cuerpo(f"<p>dato {forma} fin</p>")
                self.assertNotIn(forma, texto)
                self.assertIn(TAPADO, texto)


SECRETO_RARO = "Tok3n/ab+cd=Zq9x&y<z>'\"w"


def _hex_minuscula(texto):
    return re.sub(r"%[0-9A-F]{2}", lambda m: m.group().lower(), texto)


class VariantesNuevasTest(unittest.TestCase):
    """Formas del secreto que la segunda revisión encontró sin tapar."""

    def setUp(self):
        self.e = Enmascarador([SECRETO_RARO])

    def comprobar(self, forma, nombre):
        for texto in (f"x {forma} y", json.dumps({"campo_libre": forma})):
            salida, _ = self.e.cuerpo(texto)
            self.assertNotIn(forma, salida, nombre)
            self.assertNotIn(forma[:8], salida, nombre)

    def test_url_encoding_en_minuscula_y_mayuscula(self):
        for forma in (quote(SECRETO_RARO, safe=""), _hex_minuscula(quote(SECRETO_RARO, safe="")),
                      _hex_minuscula(quote(SECRETO_RARO))):
            self.comprobar(forma, "url")

    def test_formas_de_html_escape(self):
        for forma in (html.escape(SECRETO_RARO), html.escape(SECRETO_RARO, quote=False),
                      html.escape(SECRETO_RARO).replace("&#x27;", "&#39;"),
                      html.escape(SECRETO_RARO).replace("&#x27;", "&apos;")):
            self.comprobar(forma, "html")

    def test_base64_de_un_texto_mayor_que_contiene_el_secreto(self):
        secreto = "Tok3nSecreto9Zq"
        e = Enmascarador([secreto])
        for prefijo in ("", "x:", "ana:", "usuario1:"):
            for sufijo in ("", "!"):
                for codificar in (base64.b64encode, base64.urlsafe_b64encode):
                    forma = codificar((prefijo + secreto + sufijo).encode()).decode()
                    for f in (forma, forma.rstrip("=")):
                        salida, _ = e.cuerpo(json.dumps({"basic": f}))
                        self.assertNotIn(f, salida, (prefijo, sufijo))
                        self.assertIn(TAPADO, salida)

    def test_credencial_basic_derivada_de_usuario_y_clave(self):
        e = Enmascarador()
        e.registrar_credencial("ana:Cl4ve-Secreta")
        forma = base64.b64encode(b"ana:Cl4ve-Secreta").decode()
        for f in (forma, forma.rstrip("="), base64.urlsafe_b64encode(b"ana:Cl4ve-Secreta").decode().rstrip("=")):
            self.assertNotIn(f, e.cuerpo(json.dumps({"basic": f}))[0])
        self.assertNotIn("Cl4ve-Secreta", e.texto("clave: Cl4ve-Secreta"))

    def test_hexadecimal_en_mayusculas_y_minusculas(self):
        crudo = SECRETO_RARO.encode()
        for forma in (crudo.hex(), crudo.hex().upper()):
            self.comprobar(forma, "hex")


def _relleno(n):
    """Texto común de n caracteres, con espacios y saltos, para que no lo tape la heurística de tokens largos."""
    return ("de a pie\n" * (n // 9 + 1))[:n]


class TruncadoDespuesDeTaparTest(unittest.TestCase):
    SECRETO = "Zq81xLpA93mW"

    def test_ningun_prefijo_queda_visible_en_el_borde(self):
        limite = 16 * 1024
        e = Enmascarador([self.SECRETO])
        for desplazamiento in range(0, len(self.SECRETO) + 2):
            cuerpo = _relleno(limite - desplazamiento) + self.SECRETO + _relleno(50)
            texto, truncado = e.cuerpo(cuerpo)
            self.assertTrue(truncado)
            for k in range(4, len(self.SECRETO) + 1):
                self.assertNotIn(self.SECRETO[:k], texto, desplazamiento)
            self.assertLessEqual(len(texto), limite)

    def test_secreto_que_cruza_el_tramo_extra_tampoco_deja_prefijo(self):
        e = Enmascarador([self.SECRETO])
        cuerpo = _relleno(100) + self.SECRETO + _relleno(100)
        for limite in range(100, 100 + len(self.SECRETO) + 1):
            texto, _ = e.cuerpo(cuerpo, limite=limite)
            self.assertNotIn(self.SECRETO[:4], texto, limite)

    def test_entrada_enorme_con_costo_lineal(self):
        e = Enmascarador([self.SECRETO, SECRETO_RARO])
        cuerpo = (_relleno(1000) + self.SECRETO) * 3000
        inicio = time.process_time()
        texto, truncado = e.cuerpo(cuerpo)
        self.assertLess(time.process_time() - inicio, TOPE_S)
        self.assertTrue(truncado)
        self.assertNotIn(self.SECRETO[:4], texto)


class ValoresConocidosTest(unittest.TestCase):
    def test_se_tapa_en_cualquier_salida_aunque_la_clave_no_se_reconozca(self):
        e = Enmascarador(["Valor-Secreto-9981"])
        self.assertEqual(e.texto("el dato es Valor-Secreto-9981 fin"), f"el dato es {TAPADO} fin")
        self.assertEqual(e.url("https://a.com/x/Valor-Secreto-9981?q=1"), f"https://a.com/x/{TAPADO}?q=1")
        self.assertEqual(e.cabecera("X-Raro", "v=Valor-Secreto-9981"), f"v={TAPADO}")
        self.assertNotIn("9981", e.cuerpo('{"raro": "Valor-Secreto-9981"}')[0])

    def test_tambien_sus_formas_codificadas(self):
        valor = 'clave con "comillas" & espacios'
        e = Enmascarador([valor])
        for forma in (quote(valor, safe=""), json.dumps(valor)[1:-1], base64.b64encode(valor.encode()).decode()):
            self.assertNotIn(forma, e.texto(f"x {forma} y"))

    def test_valores_muy_cortos_no_se_registran(self):
        e = Enmascarador(["ab", "", None, 5])
        self.assertEqual(e.cantidad, 0)
        self.assertEqual(e.texto("ab ab"), "ab ab")

    def test_registrar_despues_y_orden_por_largo(self):
        e = Enmascarador()
        e.registrar("abcdef")
        e.registrar("abcdefghij")
        self.assertEqual(e.texto("abcdefghij"), TAPADO)

    def test_recorrer_estructuras(self):
        e = Enmascarador(["Valor-Secreto-9981"])
        sal = e.recorrer({"a": ["x Valor-Secreto-9981", {"b": "Valor-Secreto-9981"}], "n": 3})
        self.assertNotIn("9981", json.dumps(sal))
        self.assertEqual(sal["n"], 3)

    def test_clave_sensible(self):
        for c in ("password", "Token", "api-key", "client_secret", "newPassword"):
            self.assertTrue(clave_sensible(c), c)
        self.assertFalse(clave_sensible("nombre"))

    def test_texto_con_clave_valor_en_mensajes(self):
        e = Enmascarador()
        self.assertEqual(e.texto('falló con "password": "abc12345" y token=xyz789'),
                         f'falló con "password": "{TAPADO}" y token={TAPADO}')
        self.assertEqual(e.texto("sin nada raro"), "sin nada raro")
        self.assertEqual(e.texto(f"password={TAPADO}"), f"password={TAPADO}")


class EvidenciaTest(ServidorBase):
    def test_la_evidencia_de_una_respuesta_real_sale_tapada(self):
        pedido = analizar(f"curl -sS {self.url('/filtra')}")["pedidos"][0]
        resp = ejecutar(pedido, [self.host])
        enviado = {"metodo": "GET", "url": pedido["url"] + "?api_key=zz-1234567",
                   "cabeceras": [("Authorization", "Bearer tok-abc123"), ("Cookie", "sid=sesion-777")], "cuerpo": None}
        ev = Enmascarador(["tok-abc123"]).evidencia(enviado, resp, ["Conexión sin cifrar (http)"])
        crudo = json.dumps(ev)
        for secreto in ("hunter2", "otra-clave-larga", "ak-0123456789", "valor-cookie-xyz", "apikey-ABCDEFGH",
                        "tok-abc123", "sesion-777", "zz-1234567"):
            self.assertNotIn(secreto, crudo)
        self.assertIn("visible", crudo)
        self.assertEqual(ev["respuesta"]["estado"], 200)
        self.assertIn(["X-Otro", "visible"], ev["respuesta"]["cabeceras"])
        self.assertIn(["Set-Cookie", f"sid={TAPADO}; Path=/; HttpOnly"], ev["respuesta"]["cabeceras"])
        self.assertEqual(ev["advertencias"], ["Conexión sin cifrar (http)", "Conexión sin cifrar (http)"])

    def test_evidencia_sin_respuesta(self):
        ev = Enmascarador().evidencia({"metodo": "GET", "url": "http://a/x", "cabeceras": [], "cuerpo": "a=1"}, None)
        self.assertIsNone(ev["respuesta"])
        self.assertEqual(ev["pedido"]["cuerpo"], "a=1")


# Textos que un servidor probado puede devolver para disparar retroceso cuadrático en las regex del enmascarado.
ADVERSARIOS = {"a.": "a." * 8000, "a-": "a-" * 8000, "x=": "x" * 16000 + "=", "password": "password" * 2000,
               "password=": "password=" * 1600, "token:": "token: " * 2000, "a://": "a://" * 4000, "a:": "a:" * 8000,
               "comilla": '"' + "a" * 16000, "secret.": "secret." * 2300 + "=", "a://b:": "a://b:" * 2600,
               "escape": 'token="' + '\\"' * 8000}
TOPE_S = 1.0


class TextoAdversarialTest(unittest.TestCase):
    """El costo del enmascarado es lineal: antes, 16 KB de «a.» tardaban unos 10 s de CPU."""

    def medir(self, nombre, funcion):
        inicio = time.process_time()
        funcion()
        self.assertLess(time.process_time() - inicio, TOPE_S, nombre)

    def test_texto_cuerpo_y_cabeceras_en_tiempo_acotado(self):
        e = Enmascarador(["supersecreto"])
        for nombre, texto in ADVERSARIOS.items():
            with self.subTest(nombre):
                self.medir(nombre, lambda: e.texto(texto))
                self.medir(nombre, lambda: e.cuerpo(texto.encode()))
                self.medir(nombre, lambda: e.cabecera("X-Algo", texto * 4))
                self.medir(nombre, lambda: e.cabecera("Location", texto * 4))

    def test_estructura_tapar_en_tiempo_acotado(self):
        for nombre, texto in ADVERSARIOS.items():
            with self.subTest(nombre):
                self.medir(nombre, lambda: estructura.tapar(texto, todo=True))
                self.medir(nombre, lambda: estructura.valores_secretos(texto))

    def test_captura_de_una_respuesta_hostil_en_tiempo_acotado(self):
        e = Enmascarador()
        respuesta = type("R", (), {"estado": 200, "razon": "OK", "cabeceras": [("X-Eco", "a." * 32000)],
                                   "cuerpo": ("a." * 8000 + "\n").encode() * 8, "truncado": False, "tiempo_ms": 1,
                                   "url_final": "http://h/", "redirecciones": [], "advertencias": []})()
        evidencia = e.evidencia({"metodo": "GET", "url": "http://h/", "cabeceras": []}, respuesta)
        resultado = {"nombre": "hostil", "estado": "cumplida",
                     "pasos": [{"id": "p", "estado": "cumplida", "evidencia": evidencia}]}
        self.medir("captura", lambda: captura.generar(resultado, enmascarador=e))

    def test_valor_de_cabecera_recortado(self):
        valor = Enmascarador().cabecera("X-Eco", "b" * 60000)
        self.assertEqual(len(valor), MAX_VALOR_CABECERA + 1)
        self.assertTrue(valor.endswith("…"))

    def test_el_anclaje_no_pierde_claves_con_prefijo(self):
        e = Enmascarador()
        self.assertEqual(e.texto('{"db.password": "abc", "x-api-key = zzz"}'),
                         f'{{"db.password": "{TAPADO}", "x-api-key = {TAPADO}"}}')
        self.assertEqual(e.texto("a.mi_token=xyz ...redis://u:p2@h 1a://u:p3@h"),
                         f"a.mi_token={TAPADO} ...redis://u:{TAPADO}@h 1a://u:{TAPADO}@h")
        self.assertEqual(estructura.tapar("db.password = 'abcdefgh' x-postgres://u:pw@h"),
                         "db.password = 'abcd********' x-postgres://u:********@h")


if __name__ == "__main__":
    unittest.main()
