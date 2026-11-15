"""1.2.0: progreso en vivo, contrato OpenAPI, datos sensibles y las páginas de detalle de la web."""
import importlib
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from escaner import contrato, datos_sensibles
from escaner.carriles import Carril
from escaner.endpoints import Endpoint
from escaner.modelo import Hallazgo, ResultadoCarril
from escaner.progreso import Progreso, leer


def hallazgo(tipo="sast", regla="r1", archivo="src/server.js", prioridad="P2", titulo="t", severidad="alta"):
    return Hallazgo(tipo=tipo, regla=regla, titulo=titulo, severidad=severidad, herramientas=("semgrep",),
                    archivo=archivo, linea=3, prioridad=prioridad)


class ProgresoEnVivo(unittest.TestCase):
    def test_registra_cada_cambio(self):
        with tempfile.TemporaryDirectory() as tmp:
            ruta = Path(tmp) / "en_curso.json"
            p = Progreso(ruta)
            p.iniciar("pagos", "abc")
            carril = Carril("semgrep", ("semgrep",), Path("x"), 60)
            p.planificar([carril], [ResultadoCarril("bearer", "omitido", motivo="no se eligió")])
            self.assertEqual(leer(ruta)["carriles"]["semgrep"]["estado"], "espera")
            p.empezar("semgrep")
            self.assertEqual(leer(ruta)["carriles"]["semgrep"]["estado"], "corre")
            p.terminar("semgrep", "fallo", 4.2, "salió con código 2")
            datos = leer(ruta)
            self.assertEqual((datos["carriles"]["semgrep"]["estado"], datos["carriles"]["bearer"]["estado"]), ("falla", "no"))
            self.assertEqual(datos["carriles"]["semgrep"]["herramienta"], "Semgrep")

    def test_sin_ruta_no_hace_nada(self):
        Progreso(None).empezar("semgrep")


class Contrato(unittest.TestCase):
    def test_une_especificacion_y_codigo(self):
        endpoints = [Endpoint("POST", "/api/pagos", "openapi.yaml", 9, "OpenAPI"),
                     Endpoint("POST", "/api/pagos", "src/server.js", 17, "Express"),
                     Endpoint("DELETE", "/api/clientes/:id", "src/server.js", 30, "Express"),
                     Endpoint("ANY", "/legacy/<int:id>", "app/vistas.py", 4, "Flask")]
        documento, resumen = contrato.construir("demo", "abc123", endpoints, [hallazgo(archivo="src/server.js")])
        self.assertEqual(documento["openapi"], "3.0.3")
        self.assertEqual(resumen["origen"], "especificacion-del-repo-y-codigo")
        borrar = documento["paths"]["/api/clientes/{id}"]["delete"]
        self.assertFalse(borrar["x-omega-documentado"])
        self.assertEqual(borrar["parameters"][0]["name"], "id")
        self.assertTrue(documento["paths"]["/legacy/{id}"]["get"]["x-omega-metodo-incierto"])
        self.assertEqual(resumen["sin_documentar"], 2)
        self.assertEqual(resumen["total"], 3)
        pagos = next(o for o in resumen["endpoints"] if o["ruta"] == "/api/pagos")
        self.assertTrue(pagos["documentado"])
        self.assertEqual(pagos["hallazgos"], 1)
        ids = [op["operationId"] for ops in documento["paths"].values() for op in ops.values()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_inferido_sin_especificacion(self):
        _, resumen = contrato.construir("demo", "", [Endpoint("GET", "/salud", "a.js", 1, "Express")], [])
        self.assertEqual((resumen["origen"], resumen["sin_documentar"]), ("inferido-del-codigo", 0))


class DatosSensibles(unittest.TestCase):
    def test_resume_datos_y_terceros(self):
        hallazgos = [hallazgo("datos", "reglas.pan-hardcodeado", prioridad="P1"),
                     hallazgo("datos", "reglas.pan-hardcodeado", prioridad="P3"),
                     hallazgo("secreto", "aws-key", prioridad="P1"),
                     hallazgo("sast", "sqli")]
        flujo = {"data_types": [{"name": "Email Address", "detectors": [{"name": "js", "locations": [{"filename": "a.js", "line_number": 2}]}]}],
                 "components": [{"name": "Stripe", "type": "third_party", "locations": [{"filename": "pagos.js", "line_number": 9}]}]}
        r = datos_sensibles.resumir(hallazgos, flujo)
        self.assertEqual(r["total_lugares"], 3)
        tarjeta = next(d for d in r["por_dato"] if d["dato"] == "Tarjeta")
        self.assertEqual((tarjeta["cantidad"], tarjeta["peor"]), (2, "P1"))
        self.assertEqual(r["terceros"][0]["nombre"], "Stripe")
        self.assertEqual(r["tipos_flujo"][0], {"nombre": "Email Address", "lugares": 1})
        self.assertFalse(datos_sensibles.resumir([], None)["hay_flujo"])


class PaginasDeDetalle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raiz = Path(tempfile.mkdtemp())
        for carpeta in ("config", "historial/logs", "informes/pagos/esc1"):
            (cls.raiz / carpeta).mkdir(parents=True)
        esc = cls.raiz / "informes" / "pagos" / "esc1"
        hallazgos = [hallazgo("datos", "reglas.pan-hardcodeado", prioridad="P1", titulo="Tarjeta en <script>"),
                     hallazgo("sca", "CVE-1", prioridad="P0", titulo="Librería explotada")]
        (esc / "hallazgos.json").write_text(json.dumps({"hallazgos": [
            {"tipo": h.tipo, "regla": h.regla, "titulo": h.titulo, "severidad": h.severidad, "herramientas": list(h.herramientas),
             "archivo": h.archivo, "linea": h.linea, "prioridad": h.prioridad, "nuevo": True} for h in hallazgos]}))
        (esc / "metadata.json").write_text(json.dumps({"repo": "pagos", "commit": "9b04e1d0aa", "rama": "main"}))
        (esc / "resumen.json").write_text(json.dumps({"carriles": [{"nombre": "semgrep", "estado": "ok", "duracion_s": 61.0},
                                                                   {"nombre": "bearer", "estado": "omitido", "motivo": "no se eligió"}]}))
        documento, resumen = contrato.construir("pagos", "9b04e1d", [Endpoint("DELETE", "/api/x/:id", "src/server.js", 3, "Express")], hallazgos)
        (esc / "openapi.json").write_text(json.dumps(documento))
        (esc / "contrato.json").write_text(json.dumps(resumen))
        (esc / "datos_sensibles.json").write_text(json.dumps(datos_sensibles.resumir(hallazgos, None)))
        (esc / "informe.html").write_text("<p>informe</p>")
        (cls.raiz / "historial" / "logs" / "unico_x.log").write_text("=== escanear\n  [ok] semgrep (61 s)\n  [fallo] osv (4 s)\n<b>\n")
        (cls.raiz / "historial" / "corridas.jsonl").write_text(json.dumps(
            {"inicio": "2026-11-15T11:05", "fin": "2026-11-15T11:11", "repo": "github.com/mi-org/pagos", "motivo": "único",
             "resultado": "ok", "informe": "pagos/esc1", "log": "logs/unico_x.log"}) + "\n")
        (cls.raiz / "config" / "estado.json").write_text(json.dumps({"en_curso": "mi-org/clientes", "proximas": {}}))
        (cls.raiz / "historial" / "en_curso.json").write_text(json.dumps(
            {"etapa": "herramientas", "inicio": 0, "carriles": {"grype": {"herramienta": "Grype", "que": "Dependencias", "estado": "ok", "duracion": 21},
                                                                 "semgrep": {"herramienta": "Semgrep", "que": "Código", "estado": "corre", "desde": 0}}}))
        entorno = {"OMEGA_WEB_CONFIG": str(cls.raiz / "config"), "OMEGA_WEB_HISTORIAL": str(cls.raiz / "historial"),
                   "OMEGA_WEB_INFORMES": str(cls.raiz / "informes")}
        with mock.patch.dict(os.environ, entorno):
            from escaner import web
            cls.web = importlib.reload(web)
        from http.server import ThreadingHTTPServer
        cls.servidor = ThreadingHTTPServer(("127.0.0.1", 0), cls.web.Manejador)
        cls.base = f"http://127.0.0.1:{cls.servidor.server_port}"
        threading.Thread(target=cls.servidor.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()
        cls.servidor.server_close()
        shutil.rmtree(cls.raiz, ignore_errors=True)
        from escaner import web
        importlib.reload(web)

    def pedir(self, ruta):
        try:
            with urllib.request.urlopen(self.base + ruta) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode()

    def test_detalle_de_la_corrida(self):
        estado, cuerpo = self.pedir("/corrida?i=pagos/esc1")
        self.assertEqual(estado, 200)
        for texto in ("Riesgo crítico", "Lo más urgente", "Librería explotada", "Diagramas", "Contrato OpenAPI",
                      "/corrida/datos?i=pagos/esc1", "Semgrep", "No corrió", "2 nuevos"):
            self.assertIn(texto, cuerpo)
        self.assertIn("Tarjeta en &lt;script&gt;", cuerpo)
        self.assertNotIn("<script>", cuerpo)

    def test_datos_y_contrato(self):
        estado, cuerpo = self.pedir("/corrida/datos?i=pagos/esc1")
        self.assertEqual(estado, 200)
        self.assertIn("Tarjeta", cuerpo)
        estado, cuerpo = self.pedir("/corrida/contrato?i=pagos/esc1")
        self.assertEqual(estado, 200)
        self.assertIn("/api/x/{id}", cuerpo)
        self.assertIn("Inferido del código", cuerpo)
        self.assertIn("openapi.json", cuerpo)

    def test_historial_progreso_y_log(self):
        _, cuerpo = self.pedir("/historial?f=unicos")
        self.assertIn("/corrida?i=pagos/esc1", cuerpo)
        self.assertIn("Escaneando", cuerpo)
        _, cuerpo = self.pedir("/progreso")
        self.assertIn("Semgrep", cuerpo)
        self.assertIn("1 de 2", cuerpo)
        self.assertIn('http-equiv="refresh"', cuerpo)
        _, cuerpo = self.pedir("/")
        self.assertIn("Escaneando ahora: mi-org/clientes", cuerpo)
        _, cuerpo = self.pedir("/log?f=logs/unico_x.log")
        self.assertIn('class="l-ok"', cuerpo)
        self.assertIn('class="l-falla"', cuerpo)
        self.assertIn("&lt;b&gt;", cuerpo)

    def test_rutas_invalidas(self):
        for ruta in ("/corrida?i=../../etc", "/corrida?i=pagos/no-existe", "/corrida/contrato?i=a/b/c", "/log?f=../config/estado.json"):
            with self.subTest(ruta=ruta):
                self.assertEqual(self.pedir(ruta)[0], 400)

    def test_estilos_sin_nada_en_linea(self):
        for ruta in ("/", "/historial", "/corrida?i=pagos/esc1", "/corrida/contrato?i=pagos/esc1", "/ajustes", "/progreso"):
            with self.subTest(ruta=ruta):
                _, cuerpo = self.pedir(ruta)
                self.assertNotIn(" style=", cuerpo)
                self.assertNotIn("<script", cuerpo)


if __name__ == "__main__":
    unittest.main()
