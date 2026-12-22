"""Captura SVG de la evidencia: escape de lo que viene del servidor probado, lista blanca, determinismo, tapado."""
import copy
import hashlib
import re
import unittest
import xml.etree.ElementTree as ET

from omega.curls import captura as K
from omega.curls import variables as V
from omega.curls.enmascarado import Enmascarador

from curls_servidor import CLAVE, SESION, TOKEN, XSS, ServidorBase
from test_curls_variables import prueba_ciclo

SVG = "{http://www.w3.org/2000/svg}"
ETIQUETAS = {"svg", "title", "rect", "line", "text"}
ATRIBUTOS = {"xmlns", "role", "width", "height", "viewBox", "font-family", "font-size", "x", "y", "x1", "y1", "x2", "y2",
             "fill", "stroke", "stroke-width", "{http://www.w3.org/XML/1998/namespace}space"}


def revisar_lista_blanca(caso, svg):
    raiz = ET.fromstring(svg)  # falla si no está bien formado
    for nodo in raiz.iter():
        etiqueta = nodo.tag.replace(SVG, "")
        caso.assertIn(etiqueta, ETIQUETAS)
        for atributo in nodo.attrib:
            caso.assertIn(atributo, ATRIBUTOS)
    for prohibido in ("<script", "foreignobject", "href", "<image", "<style", "@import", "javascript:", "<img"):
        caso.assertNotIn(prohibido, svg.lower())
    return raiz


def resultado_fijo():
    return {
        "estado": "incumplida", "advertencias": ["Verificación de certificado desactivada"],
        "pasos": [{
            "id": "login", "estado": "incumplida", "motivo": "No se cumplió el criterio: Fallaron: El login responde 200",
            "http_estado": 401, "duracion_ms": 12, "extraidas": [], "advertencias": ["--http2: Se ignora: OMEGA usa HTTP/1.1."],
            "aserciones": {"descripcion": "Se cumplen todas", "cumplida": False, "esperado": "todas las aserciones cumplidas",
                           "obtenido": "1 de 2 cumplidas", "motivo": "Fallaron: El login responde 200",
                           "hijos": [{"descripcion": "El login responde 200", "cumplida": False, "esperado": "estado 200",
                                      "obtenido": "401", "motivo": ""},
                                     {"descripcion": "Es rápido", "cumplida": True, "esperado": "hasta 2000 ms",
                                      "obtenido": "12 ms", "motivo": ""}]},
            "evidencia": {
                "pedido": {"metodo": "POST", "url": "https://api.ejemplo.com/login",
                           "cabeceras": [["Content-Type", "application/json"], ["Authorization", "Bearer ********"]],
                           "cuerpo": '{"usuario": "ana", "clave": "********"}'},
                "respuesta": {"estado": 401, "razon": "Unauthorized", "cabeceras": [["Content-Type", "application/json"]],
                              "cuerpo": '{"error": "credenciales"}', "truncado": False, "tiempo_ms": 12,
                              "url_final": "https://api.ejemplo.com/login", "redirecciones": []},
                "advertencias": []}}]}


class EntidadesDeControlTest(unittest.TestCase):
    def test_entidades_numericas_de_control_no_llegan_al_texto(self):
        svg = K.generar(resultado_fijo(), nombre="Demo")
        self.assertTrue(K.es_confiable(svg))
        for entidad in ("&#13;", "&#9;"):  # html.unescape las vuelve \r y \t
            alterado = svg.replace("Resultado:", "Resultado" + entidad, 1)
            self.assertNotEqual(alterado, svg)
            self.assertFalse(K.es_confiable(alterado))
            self.assertEqual(K.texto(alterado), ["(la captura no se puede mostrar como texto: no pasó la verificación)"])


class EscapeTest(unittest.TestCase):
    def test_escapa_marcado_y_comillas(self):
        self.assertEqual(K.escapar('<a href="x">&\'</a>'), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;")

    def test_control_formato_y_no_ascii(self):
        self.assertEqual(K.escapar("a\x00b\x1bc\x7fd"), "a·b·c·d")
        self.assertEqual(K.escapar("x\u202ey"), "x·y")  # inversión del sentido del texto
        self.assertEqual(K.escapar("\ud800"), "·")
        self.assertEqual(K.escapar("ñ€😀"), "&#241;&#8364;&#128512;")
        self.assertEqual(K.escapar("\ufffe"), "·")


class CapturaTest(ServidorBase):
    def correr(self, prueba=None, secretos=None):
        return V.ejecutar_prueba(prueba or prueba_ciclo(self.host),
                                 secretos={"login_clave": CLAVE} if secretos is None else secretos)

    def test_ciclo_completo_es_un_svg_bien_formado_con_lista_blanca(self):
        r = self.correr()
        svg = K.generar(r, nombre="Ciclo de sesión")
        raiz = revisar_lista_blanca(self, svg)
        self.assertEqual(raiz.tag, SVG + "svg")
        for texto in ("PRUEBA CURL", "Paso 1", "login", "PEDIDO", "RESPUESTA", "ASERCIONES", "[CUMPLE]",
                      "El login responde 200", "El token revocado ya no sirve", "HTTP 200"):
            self.assertIn(texto, svg)

    def test_el_secreto_no_aparece_nunca_en_el_svg(self):
        r = self.correr()
        enm = Enmascarador([TOKEN, SESION, CLAVE])
        for svg in (K.generar(r, nombre="x"), K.generar(r, nombre="x", enmascarador=enm)):
            for secreto in (TOKEN, SESION, CLAVE):
                self.assertNotIn(secreto, svg)
            self.assertIn("********", svg)
        # aunque llegue un resultado sin tapar, el enmascarador de la ejecución lo tapa
        crudo = resultado_fijo()
        crudo["pasos"][0]["motivo"] = f"falló con {TOKEN}"
        crudo["pasos"][0]["evidencia"]["pedido"]["cuerpo"] = f"x {CLAVE}"
        svg = K.generar(crudo, nombre="x", enmascarador=enm)
        self.assertNotIn(TOKEN, svg)
        self.assertNotIn(CLAVE, svg)

    def test_payload_script_y_onload_de_la_respuesta_queda_escapado(self):
        prueba = {"version": 1, "nombre": "XSS", "hosts_permitidos": [self.host],
                  "pasos": [{"id": "hostil", "curl": f"curl http://{self.host}/xss",
                             "criterio": {"tipo": "cuerpo", "contiene": "<script>alert(1)</script>",
                                          "descripcion": 'Contiene <b>"onload=x'}}]}
        r = self.correr(prueba)
        self.assertEqual(r["estado"], "cumplida")
        svg = K.generar(r, nombre='</title><script>alert("nombre")</script>')
        raiz = revisar_lista_blanca(self, svg)
        self.assertNotIn("<script", svg)
        self.assertNotIn('"onload=', svg)
        self.assertNotIn("<img", svg)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", svg)
        self.assertIn("&quot;onload=alert(2)", svg)
        self.assertIn("&lt;img src=x onerror=alert(3)&gt;", svg)
        # el texto hostil vive como texto de un nodo, nunca como nodo
        textos = " ".join(n.text or "" for n in raiz.iter(SVG + "text"))
        self.assertIn(XSS.split(" ")[0], textos)
        self.assertEqual(len(list(raiz.iter(SVG + "script"))), 0)
        titulo = raiz.find(SVG + "title").text
        self.assertIn("<script>", titulo)  # texto del título, ya decodificado, no un nodo
        self.assertEqual(svg.count("<title>"), 1)

    def test_cabecera_hostil_de_la_respuesta_tambien_se_escapa(self):
        svg = K.generar(self.correr({"version": 1, "nombre": "h", "hosts_permitidos": [self.host],
                                     "pasos": [{"id": "a", "curl": f"curl http://{self.host}/xss"}]}))
        self.assertIn("X-Evil: &lt;script&gt;", svg)
        revisar_lista_blanca(self, svg)

    def test_determinismo_y_hash(self):
        a, b = K.generar(resultado_fijo(), nombre="Fija"), K.generar(copy.deepcopy(resultado_fijo()), nombre="Fija")
        self.assertEqual(a, b)
        self.assertEqual(K.hash_captura(a), hashlib.sha256(a.encode()).hexdigest())
        self.assertEqual(K.hash_captura(a), K.hash_captura(b))
        self.assertNotEqual(a, K.generar(resultado_fijo(), nombre="Otra"))
        self.assertNotRegex(a, r"\d{4}-\d{2}-\d{2}")  # sin fechas

    def test_veredicto_de_cada_asercion_y_avisos(self):
        svg = K.generar(resultado_fijo(), nombre="Fija")
        revisar_lista_blanca(self, svg)
        for texto in ("[FALLA] Se cumplen todas", "[FALLA] El login responde 200", "[CUMPLE] Es rápido".replace("á", "&#225;"),
                      "esperado: estado 200", "obtenido: 401", "AVISO Verificaci&#243;n de certificado desactivada",
                      "AVISO --http2", "Bearer ********", "INCUMPLIDA"):
            self.assertIn(texto, svg)
        self.assertEqual(len(re.findall(r"font-family", svg)), 1)
        self.assertIn('font-family="monospace"', svg)

    def test_cuerpo_largo_se_trunca(self):
        r = resultado_fijo()
        r["pasos"][0]["evidencia"]["respuesta"]["cuerpo"] = "\n".join(f"linea {i}" for i in range(500))
        r["pasos"][0]["evidencia"]["respuesta"]["cabeceras"] = [["X-%d" % i, "v"] for i in range(100)]
        svg = K.generar(r)
        self.assertIn("linea 39", svg)
        self.assertNotIn("linea 40<", svg)
        self.assertIn("X-29: v", svg)
        self.assertNotIn("X-30: v", svg)
        self.assertEqual(svg.count("…") + svg.count("&#8230;"), 2)
        r["pasos"][0]["evidencia"]["respuesta"]["cuerpo"] = "z" * 100000
        self.assertLess(len(K.generar(r)), 200000)

    def test_lineas_largas_se_parten_al_ancho(self):
        r = resultado_fijo()
        r["pasos"][0]["evidencia"]["respuesta"]["cuerpo"] = "a" * 300
        raiz = ET.fromstring(K.generar(r))
        self.assertTrue(all(len(n.text or "") <= K.COLUMNAS for n in raiz.iter(SVG + "text")))

    def test_dimensiones_fijas_por_cantidad_de_lineas(self):
        raiz = ET.fromstring(K.generar(resultado_fijo()))
        n = len(list(raiz.iter(SVG + "text")))
        self.assertEqual(raiz.get("width"), str(K.ANCHO))
        self.assertGreaterEqual(int(raiz.get("height")), 2 * K.MARGEN + K.ALTO_LINEA * n)

    def test_resultado_vacio_y_no_ejecutado(self):
        svg = K.generar({}, nombre="Nada")
        revisar_lista_blanca(self, svg)
        self.assertIn("NO_EJECUTADA", svg)

    def test_omitido_muestra_el_motivo(self):
        prueba = prueba_ciclo(self.host)
        prueba["pasos"][0]["continuar_si_falla"] = "omitir"
        svg = K.generar(self.correr(prueba, secretos={"login_clave": "mala"}), nombre="x")
        self.assertIn("OMITIDO", svg)
        self.assertIn("Depende de", svg)
        self.assertNotIn("mala", svg.replace("malas", ""))


if __name__ == "__main__":
    unittest.main()
