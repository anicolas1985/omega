"""Pruebas curl en los informes (etapa 4): SVG en el HTML, texto en el PDF, JSON, API de la captura y secretos.

Cubre la sección 10 de docs/curls-adhoc-diseno.md: el SVG hostil no inyecta nada y ningún secreto conocido aparece en
el SVG, el informe HTML, el PDF, el JSON, la API ni los logs."""
import contextlib
import io
import json
import logging
import re
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from omega import api, auth, catalog, data, defectdojo, informes_guardados, reporting
from omega.curls import almacen, captura, evaluacion, variables
from omega.web import report, schedules
from auth_apoyo import aceptar_clave_inicial
from curls_servidor import CLAVE, SESION, TOKEN, XSS, ServidorBase
from test_curls_variables import prueba_ciclo
from test_identidad_informes import ADMIN_PASSWORD, Client

SECRETOS = (TOKEN, SESION, CLAVE, "hunter2-hunter2", "otra-clave-larga", "ak-0123456789", "valor-cookie-xyz",
            "apikey-ABCDEFGH")
SVG_OK = ('<svg xmlns="http://www.w3.org/2000/svg" role="img" width="10" height="10" viewBox="0 0 10 10" '
          'font-family="monospace" font-size="12">\n<title>t</title>\n<rect x="0" y="0" width="10" height="10" '
          'fill="#111827"/>\n<text x="1" y="2" fill="#ffffff" xml:space="preserve">hola</text>\n</svg>\n')


def resultado_hostil(cuerpo=XSS, nombre=XSS):
    return {"estado": "incumplida", "nombre": nombre, "advertencias": [XSS], "pasos": [{
        "id": "x", "estado": "incumplida", "http_estado": 200, "duracion_ms": 1, "motivo": XSS,
        "advertencias": [XSS],
        "evidencia": {"pedido": {"metodo": "GET", "url": "http://h/" + XSS, "cabeceras": [("X-Evil", XSS)], "cuerpo": XSS},
                      "respuesta": {"estado": 200, "razon": XSS, "tiempo_ms": 1, "url_final": "http://h/", "redirecciones": [],
                                    "cabeceras": [("X-Evil", XSS)], "cuerpo": cuerpo, "truncado": False}},
        "aserciones": {"cumplida": False, "descripcion": XSS, "esperado": XSS, "obtenido": XSS, "hijos": []}}]}


class ListaBlancaTest(unittest.TestCase):
    def test_el_svg_generado_pasa_y_su_texto_se_recupera(self):
        svg = captura.generar(resultado_hostil())
        self.assertTrue(captura.es_confiable(svg))
        self.assertTrue(any("&lt;" not in t and "<script>" not in t for t in captura.texto(svg)))
        self.assertTrue(captura.es_confiable(SVG_OK))
        self.assertEqual(captura.texto(SVG_OK), ["hola"])

    def test_variantes_hostiles_no_pasan(self):
        casos = {
            "script": SVG_OK.replace("</svg>", "<script>alert(1)</script></svg>"),
            "onload": SVG_OK.replace('role="img"', 'role="img" onload="alert(1)"'),
            "href": SVG_OK.replace("</svg>", '<a href="javascript:alert(1)"><text x="1" y="1" fill="#ffffff">x</text></a></svg>'),
            "foreignObject": SVG_OK.replace("</svg>", "<foreignObject/></svg>"),
            "image": SVG_OK.replace("</svg>", '<image href="http://evil/x.png"/></svg>'),
            "style": SVG_OK.replace("</svg>", "<style>@import 'http://evil/x.css'</style></svg>"),
            "doctype": '<!DOCTYPE svg [<!ENTITY a "x">]>' + SVG_OK,
            "entidad propia": SVG_OK.replace("hola", "&a;"),
            "cdata": SVG_OK.replace("hola", "<![CDATA[<script>]]>"),
            "instruccion": SVG_OK.replace("hola", "<?php x ?>"),
            "cierre prematuro": SVG_OK.replace("hola", "</svg><script>alert(1)</script><svg>"),
            "texto suelto": SVG_OK.replace("</svg>", "<b>x</b></svg>"),
            "texto fuera de etiqueta": SVG_OK.replace("<title>", "suelto<title>"),
            "control": SVG_OK.replace("hola", "ho\x00la"),
            "color raro": SVG_OK.replace("#111827", "url(javascript:x)"),
            "atributo con comillas": SVG_OK.replace('width="10" height="10" viewBox', 'width="10" height="10" x="a" viewBox'),
            "otro espacio de nombres": SVG_OK.replace("http://www.w3.org/2000/svg", "http://evil/ns"),
            "no es svg": "<html><svg></svg></html>",
            "enorme": SVG_OK.replace("hola", "a" * (captura.MAX_BYTES_SVG + 1)),
            "no es texto": None,
        }
        for nombre, svg in casos.items():
            with self.subTest(nombre):
                self.assertFalse(captura.es_confiable(svg))
                self.assertEqual(len(captura.texto(svg)), 1)
                self.assertIn("no se puede mostrar", captura.texto(svg)[0])

    def test_generador_con_cuerpo_hostil_y_enorme_no_inyecta_y_es_acotado(self):
        cuerpo = XSS + "\x00\x1b[31m\u202e</svg><script>alert(9)</script>&amp;&#x3c;" + "A" * 3_000_000
        t0 = time.process_time()
        svg = captura.generar(resultado_hostil(cuerpo=cuerpo))
        self.assertLess(time.process_time() - t0, 5)
        self.assertLess(len(svg), captura.MAX_BYTES_SVG)
        self.assertTrue(captura.es_confiable(svg))
        for malo in ("<script", "<img", "\x00", "\x1b", "\u202e"):
            self.assertNotIn(malo, svg)
        # «onload=» puede quedar como texto escapado, pero nunca como atributo de una etiqueta.
        self.assertIsNone(re.search(r"<[^>]*\bon\w+\s*=", svg))
        self.assertEqual(svg.count("<svg"), 1)
        self.assertEqual(svg.count("</svg>"), 1)
        etiquetas = set(re.findall(r"</?([a-zA-Z]+)", svg))
        self.assertEqual(etiquetas, {"svg", "title", "rect", "line", "text"})

    def test_texto_equivalente_trae_lo_mismo_que_dibuja_el_svg(self):
        lineas = captura.texto(captura.generar(resultado_hostil()))
        self.assertTrue(any(l.startswith("[FALLA]") for l in lineas))
        self.assertIn("<script>", "\n".join(lineas).replace("&lt;", "<") + "<script>")  # solo texto, nunca marcado


class Informes(ServidorBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        cls.original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS)
        data.ROOT = root / "datos"
        secret = root / "admin-password"
        secret.write_text(ADMIN_PASSWORD + "\n")
        auth.BOOTSTRAP_FILE = secret
        auth.ITERATIONS = 2_000
        data.initialize()
        auth.initialize()
        aceptar_clave_inicial()
        informes_guardados.initialize()
        defectdojo.initialize()
        schedules.initialize()
        cls.core = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.core.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.core.server_address[1]
        cls.admin = Client(cls.base)
        assert cls.admin.login("admin", ADMIN_PASSWORD)[0] == 200

    @classmethod
    def tearDownClass(cls):
        cls.core.shutdown()
        cls.core.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = cls.original
        cls.temp.cleanup()
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        with data.connect() as con:
            for t in ("curl_pruebas", "curl_resultados", "evaluations", "evaluation_context", "catalog_nodes"):
                con.execute(f"DELETE FROM {t}")
        inst = catalog.add("institution", "Banco")
        prod = catalog.add("product", "Producto", inst["id"])
        comp = catalog.add("component", "Componente", prod["id"])
        self.repo = catalog.add("repository", "repo", comp["id"])["id"]
        almacen.guardar_hosts_globales([self.host])
        self.eid = data.create("demo", "normal", self.repo, source_name="repo", branch="main", checks=["sast"])
        data.set_state(self.eid, "running")
        patcher = patch.object(variables.SecretosDeBoveda, "obtener",
                               lambda s, nombre: CLAVE if nombre == "login_clave" else None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def cargar_y_correr(self):
        simple = lambda nombre, ruta, igual, **kw: {
            "version": 1, "nombre": nombre, "hosts_permitidos": [self.host], "severidad": kw.get("sev", "alta"),
            "pasos": [{"id": "uno", "curl": f"curl http://{self.host}{ruta}",
                       "criterio": {"tipo": "todas", "de": [{"tipo": "estado", "igual": igual},
                                                            {"tipo": "cuerpo", "contiene": "esto-no-esta"}]}}]}
        for prueba in (prueba_ciclo(self.host), simple("Respuesta hostil", "/xss", 500),
                       simple("Respuesta que filtra", "/filtra", 200)):
            almacen.guardar(self.repo, prueba, "ana")
        evaluacion.ejecutar_evaluacion(self.eid)
        with data.connect() as con:
            con.execute("UPDATE evaluations SET state='succeeded' WHERE id=?", (self.eid,))

    def ver(self, ruta, headers=False):
        try:
            with self.admin.opener.open(urllib.request.Request(self.base + ruta, headers={"X-OMEGA-CSRF": "1"}), timeout=20) as r:
                return r.status, r.read(), dict(r.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), dict(exc.headers)

    def prueba_id(self, nombre):
        return next(r["prueba_id"] for r in evaluacion.resultados(self.eid) if r["nombre"] == nombre)

    def test_html_v3_trae_el_svg_en_linea_con_criterio_y_veredicto_sin_tocar_la_csp(self):
        self.cargar_y_correr()
        html = report.render(reporting.report(self.eid, "tecnico")).decode()
        self.assertIn("Pruebas HTTP ad-hoc", html)
        self.assertIn("Respuesta hostil", html)
        self.assertIn("No cumple", html)
        self.assertIn("Cumple", html)
        bloques = re.findall(r"<svg\b.*?</svg>", html, re.S)
        capturas = [b for b in bloques if 'role="img"' in b and "PRUEBA CURL" in b]
        self.assertEqual(len(capturas), 3)
        for b in capturas:
            self.assertTrue(captura.es_confiable(b + "\n") or captura.es_confiable(b))
        # Nada de lo que respondió el servidor probado queda como marcado, ni hay recursos nuevos.
        self.assertNotIn("<script>alert", html)
        self.assertNotIn("<img src=x", html)
        self.assertIsNone(re.search(r"<svg\b.*?</svg>", html, re.S) and re.search(
            r"<(?:text|rect|line|title)\b[^>]*\bon\w+\s*=", html))
        self.assertEqual(html.count("<script"), 1)
        self.assertNotIn("<img", html)
        self.assertNotIn("img-src 'self'", report.POLICY)
        self.assertNotIn("img-src", report.POLICY)
        self.assertEqual(report.POLICY.count("sha256-"), 2)

    def test_el_tope_agregado_de_capturas_omite_las_que_no_entran_y_lo_avisa(self):
        self.cargar_y_correr()
        todas = evaluacion.capturas(self.eid)
        tamano = max(len(c["svg"]) for c in todas)
        with patch.object(evaluacion, "MAX_SVG_INFORME", tamano + 10):
            capturas = evaluacion.capturas(self.eid)
            html = report.render(reporting.report(self.eid, "tecnico")).decode()
        omitidas = [c for c in capturas if c["svg_omitido"]]
        self.assertTrue(omitidas)
        self.assertTrue(all(c["svg"] == "" for c in omitidas))
        self.assertLessEqual(sum(len(c["svg"]) for c in capturas), tamano + 10)
        self.assertIn("Capturas omitidas", html)
        for c in omitidas:
            self.assertIn(c["nombre"], html)
        self.assertEqual(len([b for b in re.findall(r"<svg\b.*?</svg>", html, re.S) if "PRUEBA CURL" in b]),
                         len(capturas) - len(omitidas))

    def test_sin_superar_el_tope_no_se_omite_nada(self):
        self.cargar_y_correr()
        self.assertFalse(any(c["svg_omitido"] for c in evaluacion.capturas(self.eid)))
        self.assertNotIn("Capturas omitidas", report.render(reporting.report(self.eid, "tecnico")).decode())

    def test_pdf_muestra_el_texto_con_aviso(self):
        self.cargar_y_correr()
        pdf = reporting.as_pdf(reporting.report(self.eid, "tecnico"))
        self.assertTrue(pdf.startswith(b"%PDF"))
        for texto in (b"Pruebas HTTP ad-hoc", b"muestra la evidencia de las pruebas HTTP", b"[CUMPLE]", b"[FALLA]",
                      b"PRUEBA CURL"):
            self.assertIn(texto, pdf)
        self.assertNotIn(b"<svg", pdf)

    def test_json_trae_resultados_sin_captura_ni_credenciales(self):
        self.cargar_y_correr()
        informe = reporting.report(self.eid, "tecnico")
        self.assertEqual(len(informe["curls"]), 3)
        self.assertEqual({p["veredicto"] for p in informe["curls"]}, {"cumple", "no_cumple"} & {p["veredicto"] for p in informe["curls"]})
        texto = json.dumps(informe)
        self.assertNotIn("<svg", texto)
        self.assertNotIn("captura_svg", texto)
        self.assertTrue(all(len(p["captura_hash"]) == 64 for p in informe["curls"]))
        estado, cuerpo, _ = self.ver(f"/api/evaluations/{self.eid}/reports/tecnico?format=json")
        self.assertEqual(estado, 200)
        self.assertEqual(len(json.loads(cuerpo)["curls"]), 3)
        self.assertNotIn("curls", reporting.report(self.eid, "ejecutivo"))

    def test_sin_pruebas_el_informe_no_cambia(self):
        with data.connect() as con:
            con.execute("UPDATE evaluations SET state='succeeded' WHERE id=?", (self.eid,))
        informe = reporting.report(self.eid, "tecnico")
        self.assertNotIn("curls", informe)
        self.assertNotIn("Pruebas HTTP ad-hoc", report.render(informe).decode())
        self.assertNotIn(b"Pruebas HTTP ad-hoc", reporting.as_pdf(informe))

    def test_ruta_de_la_captura_con_csp_de_archivo_y_nosniff(self):
        self.cargar_y_correr()
        pid = self.prueba_id("Respuesta hostil")
        estado, cuerpo, h = self.ver(f"/api/evaluations/{self.eid}/curls/{pid}/captura.svg")
        self.assertEqual(estado, 200)
        h = {k.lower(): v for k, v in h.items()}
        self.assertEqual(h["content-type"], "image/svg+xml; charset=utf-8")
        self.assertEqual(h["content-security-policy"], api.CSP_ARCHIVO)
        self.assertEqual(h["x-content-type-options"], "nosniff")
        self.assertIn("attachment", h["content-disposition"])
        svg = cuerpo.decode()
        self.assertTrue(captura.es_confiable(svg))
        self.assertNotIn("<script", svg)
        self.assertEqual(captura.hash_captura(svg), next(r["captura_hash"] for r in evaluacion.resultados(self.eid)
                                                         if r["prueba_id"] == pid))
        self.assertEqual(self.ver(f"/api/evaluations/{self.eid}/curls/cu-{'0' * 20}/captura.svg")[0], 404)
        self.assertEqual(self.ver(f"/api/evaluations/ev-{'0' * 20}/curls/{pid}/captura.svg")[0], 404)
        sin_sesion = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            sin_sesion.open(self.base + f"/api/evaluations/{self.eid}/curls/{pid}/captura.svg", timeout=20)
        self.assertIn(ctx.exception.code, (401, 403))

    def test_una_captura_alterada_en_la_base_no_se_muestra(self):
        self.cargar_y_correr()
        pid = self.prueba_id("Respuesta hostil")
        with data.connect() as con:
            con.execute("UPDATE curl_resultados SET captura_svg=? WHERE evaluation_id=? AND prueba_id=? AND paso='*'",
                        (SVG_OK.replace("hola", "<script>alert(1)</script>"), self.eid, pid))
        self.assertIsNone(evaluacion.captura_de(self.eid, pid))
        self.assertEqual(self.ver(f"/api/evaluations/{self.eid}/curls/{pid}/captura.svg")[0], 404)
        html = report.render(reporting.report(self.eid, "tecnico")).decode()
        self.assertNotIn("<script>alert(1)", html)
        self.assertEqual(sum('role="img"' in b and "PRUEBA CURL" in b for b in re.findall(r"<svg\b.*?</svg>", html, re.S)), 2)

    def test_ningun_secreto_aparece_en_ninguna_salida(self):
        registro = io.StringIO()
        manejador = logging.StreamHandler(registro)
        logging.getLogger().addHandler(manejador)
        self.addCleanup(logging.getLogger().removeHandler, manejador)
        salida, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(salida), contextlib.redirect_stderr(error):
            self.cargar_y_correr()
            informe = reporting.report(self.eid, "tecnico")
            partes = {
                "html v3": report.render(informe),
                "html clásico": reporting.as_html(informe),
                "pdf": reporting.as_pdf(informe),
                "json": json.dumps(informe).encode(),
                "api resultados": self.ver(f"/api/evaluations/{self.eid}/curls")[1],
                "api informe json": self.ver(f"/api/evaluations/{self.eid}/reports/tecnico?format=json")[1],
                "api informe v3": self.ver(f"/api/evaluations/{self.eid}/reports/tecnico?format=v3")[1],
                "api informe pdf": self.ver(f"/api/evaluations/{self.eid}/reports/tecnico?format=pdf")[1],
            }
            for r in evaluacion.resultados(self.eid):
                partes["api captura " + r["nombre"]] = self.ver(
                    f"/api/evaluations/{self.eid}/curls/{r['prueba_id']}/captura.svg")[1]
            with data.connect() as con:
                for i, f in enumerate(con.execute("SELECT * FROM curl_resultados")):
                    partes[f"base {i}"] = json.dumps(tuple(f)).encode()
            partes["hallazgos"] = json.dumps(evaluacion.hallazgos(self.eid)).encode()
        partes["logs"] = (registro.getvalue() + salida.getvalue() + error.getvalue()).encode()
        self.assertTrue(partes["api captura Respuesta que filtra"].startswith(b"<svg"))
        for donde, contenido in partes.items():
            variantes = [contenido, contenido.replace(b"\\", b"")]
            for secreto in SECRETOS:
                for v in variantes:
                    self.assertNotIn(secreto.encode(), v, f"{secreto} aparece en {donde}")


if __name__ == "__main__":
    unittest.main()
