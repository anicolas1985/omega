"""Arnés de validación dinámica: plan, veredicto por hallazgo y red sellada."""
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ops" / "dast"))
import arnes  # noqa: E402


class Servidor(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/eco":
            cuerpo = b"<p>hola <script>alert(1)</script></p>"
            self.send_response(200)
        elif self.path == "/seguro":
            cuerpo = b"<p>hola &lt;script&gt;</p>"
            self.send_response(200)
        else:
            cuerpo = b"no existe"
            self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def log_message(self, *args):
        pass


def comprobacion(hallazgo="H1", ruta="/eco", **confirma):
    return {"hallazgo": hallazgo, "metodo": "GET", "ruta": ruta,
            "confirma": confirma or {"estado": 200, "contiene": "<script>alert(1)</script>"}}


class Plan(unittest.TestCase):
    def test_acepta_un_plan_valido(self):
        arnes.validar_plan({"hallazgos": [comprobacion()]})

    def test_rechaza_urls_externas_y_rutas_absolutas(self):
        for ruta in ("http://evil.example/x", "//evil.example/x", "eco", "/x://y"):
            with self.assertRaises(arnes.PlanInvalido, msg=ruta):
                arnes.validar_plan({"hallazgos": [comprobacion(ruta=ruta)]})

    def test_exige_una_condicion_de_confirmacion(self):
        with self.assertRaises(arnes.PlanInvalido):
            arnes.validar_plan({"hallazgos": [{"hallazgo": "H", "ruta": "/", "confirma": {}}]})

    def test_limita_el_numero_de_comprobaciones(self):
        muchas = [comprobacion(hallazgo=str(i)) for i in range(arnes.MAX_COMPROBACIONES + 1)]
        with self.assertRaises(arnes.PlanInvalido):
            arnes.validar_plan({"hallazgos": muchas})


class Veredicto(unittest.TestCase):
    def test_validado_solo_si_se_cumplen_todas_las_condiciones(self):
        veredicto, _ = arnes.evaluar(comprobacion(), 200, "<script>alert(1)</script>")
        self.assertEqual(veredicto, "validado")

    def test_descartado_si_el_patron_no_aparece(self):
        veredicto, motivo = arnes.evaluar(comprobacion(), 200, "&lt;script&gt;")
        self.assertEqual(veredicto, "descartado")
        self.assertIn("patrón", motivo)

    def test_descartado_si_el_estado_no_coincide(self):
        veredicto, _ = arnes.evaluar(comprobacion(), 404, "<script>alert(1)</script>")
        self.assertEqual(veredicto, "descartado")


class Ejecucion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servidor = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Servidor)
        cls.base = f"http://127.0.0.1:{cls.servidor.server_address[1]}"
        threading.Thread(target=cls.servidor.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()
        cls.servidor.server_close()

    def test_confirma_el_eco_y_descarta_la_version_segura(self):
        plan = {"hallazgos": [comprobacion("H-eco", "/eco"),
                              comprobacion("H-seguro", "/seguro")]}
        por_id = {r["hallazgo"]: r for r in arnes.ejecutar(plan, self.base, "img@sha256:x", "abc")}
        self.assertEqual(por_id["H-eco"]["estado"], "validado")
        self.assertEqual(por_id["H-seguro"]["estado"], "descartado")
        self.assertEqual(por_id["H-eco"]["commit"], "abc")
        self.assertEqual(por_id["H-eco"]["evidencia"]["estado_http"], 200)

    def test_envia_el_cuerpo_de_un_post_como_formulario(self):
        recibido = {}

        class Eco(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                largo = int(self.headers.get("Content-Length", 0))
                recibido["tipo"] = self.headers.get("Content-Type")
                recibido["cuerpo"] = self.rfile.read(largo).decode("utf-8")
                datos = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(datos)))
                self.end_headers()
                self.wfile.write(datos)

            def log_message(self, *args):
                pass

        servidor = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Eco)
        threading.Thread(target=servidor.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{servidor.server_address[1]}"
            arnes.peticion(base, {"hallazgo": "H", "metodo": "POST", "ruta": "/x", "cuerpo": "nombre=a",
                                  "confirma": {"estado": 200}})
        finally:
            servidor.shutdown()
            servidor.server_close()
        self.assertEqual(recibido, {"tipo": "application/x-www-form-urlencoded", "cuerpo": "nombre=a"})

    def test_sin_respuesta_queda_no_probado(self):
        resultado = arnes.ejecutar({"hallazgos": [comprobacion()]}, "http://127.0.0.1:9")
        self.assertEqual(resultado[0]["estado"], "no_probado")


class SinPlan(unittest.TestCase):
    def test_los_hallazgos_sin_plan_aparecen_como_no_probados(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan = Path(tmp) / "plan.json"
            plan.write_text(json.dumps({"hallazgos": [],
                                        "sin_plan": [{"hallazgo": "H-sin", "sin_plan": "no se identificó la ruta HTTP"}]}),
                            encoding="utf-8")
            salida = Path(tmp) / "res.json"
            entorno = {"DAST_PLAN": str(plan), "DAST_SALIDA": str(salida)}
            with patch.dict(os.environ, entorno), \
                 patch.object(arnes, "red_sellada", return_value=[]), \
                 patch.object(arnes, "esperar_app", return_value=True):
                arnes.main()
            documento = json.loads(salida.read_text(encoding="utf-8"))
        resultado = documento["resultados"][0]
        self.assertEqual((resultado["hallazgo"], resultado["estado"]), ("H-sin", "no_probado"))
        self.assertEqual(resultado["motivo"], "no se identificó la ruta HTTP")
        self.assertEqual(documento["resumen"]["no_probado"], 1)

    def test_valida_que_sin_plan_tenga_hallazgo_y_motivo(self):
        with self.assertRaises(arnes.PlanInvalido):
            arnes.validar_plan({"hallazgos": [], "sin_plan": [{"hallazgo": "H"}]})


class RedSellada(unittest.TestCase):
    def test_pod_sellado_no_ejecuta_nada_y_sale_con_3(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan = Path(tmp) / "plan.json"
            plan.write_text(json.dumps({"hallazgos": [comprobacion()]}), encoding="utf-8")
            salida = Path(tmp) / "res.json"
            entorno = {"DAST_PLAN": str(plan), "DAST_SALIDA": str(salida)}
            with patch.dict(os.environ, entorno), \
                 patch.object(arnes, "red_sellada", return_value=["1.1.1.1:443"]), \
                 patch.object(arnes, "ejecutar") as ejecutar:
                codigo = arnes.main()
            self.assertEqual(codigo, 3)
            ejecutar.assert_not_called()
            documento = json.loads(salida.read_text(encoding="utf-8"))
            self.assertFalse(documento["sellado"])
            self.assertEqual(documento["resultados"][0]["estado"], "no_probado")
            self.assertIn("1.1.1.1:443", documento["resultados"][0]["motivo"])

    def test_red_sellada_detecta_un_destino_que_responde(self):
        servidor = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Servidor)
        try:
            puerto = servidor.server_address[1]
            self.assertEqual(arnes.red_sellada(destinos=[("127.0.0.1", puerto)]), [f"127.0.0.1:{puerto}"])
        finally:
            servidor.server_close()

    def test_red_sellada_sin_respuesta_devuelve_vacio(self):
        self.assertEqual(arnes.red_sellada(destinos=[("127.0.0.1", 9)]), [])


if __name__ == "__main__":
    unittest.main()
