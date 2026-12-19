"""Avisos de hallazgos críticos: detección, interfaz (API), auditoría y webhook, contra el Core HTTP real."""
import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from omega import api, auth, avisos, data
from auth_apoyo import aceptar_clave_inicial
from test_identidad_informes import ADMIN_PASSWORD, Client

TOKEN = "token-secreto-del-webhook-123"


def trivy(severidad: str) -> bytes:
    return json.dumps({"SchemaVersion": 2, "Results": [{"Target": "infra/main.tf", "Misconfigurations": [
        {"AVDID": "AVD-AWS-0086", "Title": "S3 público", "Message": "acl public-read", "Severity": severidad,
         "Status": "FAIL", "CauseMetadata": {"StartLine": 3, "Resource": "aws_s3_bucket.comprobantes"}}]}]}).encode()


class AvisosCriticos(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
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
        # Una evaluación anterior a la activación no genera aviso: no se inunda con el historial.
        cls.vieja = cls.evaluacion("CRITICAL")
        with data.connect() as con:
            con.execute("UPDATE evaluations SET created='2000-01-01T00:00:00+00:00' WHERE id=?", (cls.vieja,))
        avisos.initialize()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        cls.admin = Client(cls.base)
        assert cls.admin.login("admin", ADMIN_PASSWORD)[0] == 200
        for name, role in (("ana.aviso", "analista"), ("lec.aviso", "lector")):
            assert cls.admin.call("POST", "/api/users", {"username": name, "display": name, "role": role,
                                                         "password": "clave-de-" + name + "-segura"})[0] == 201

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = cls.original
        cls.temp.cleanup()

    @staticmethod
    def evaluacion(severidad: str) -> str:
        eid = data.create("demo", "alta", source_name="pagos-api", branch="main")
        data.store_result(eid, "trivy-fs", trivy(severidad))
        data.set_state(eid, "succeeded", "trivy-fs: succeeded")
        return eid

    def como(self, name):
        client = Client(self.base)
        self.assertEqual(client.login(name, "clave-de-" + name + "-segura")[0], 200)
        return client

    def test_criterio_de_critico(self):
        self.assertTrue(avisos.es_critico({"priority": "P0", "severity": "media"}))
        self.assertTrue(avisos.es_critico({"priority": "P1", "severity": "alta"}))
        self.assertTrue(avisos.es_critico({"priority": "P2", "severity": "critica"}))
        self.assertFalse(avisos.es_critico({"priority": "P2", "severity": "alta"}))
        self.assertFalse(avisos.es_critico({"priority": "P0", "severity": "critica", "excepcion": {"id": "x"}}))

    def test_detecta_avisa_en_la_interfaz_y_registra_quien_lo_vio(self):
        critica, alta = self.evaluacion("CRITICAL"), self.evaluacion("HIGH")
        detectadas = avisos.detectar()
        self.assertIn(critica, detectadas)
        self.assertNotIn(alta, detectadas)
        self.assertNotIn(self.vieja, detectadas)
        self.assertEqual(avisos.detectar(), [])  # Cada evaluación se mira una sola vez.
        analista = self.como("ana.aviso")
        status, body = analista.call("GET", "/api/avisos")
        self.assertEqual(status, 200, body)
        aviso = next(a for a in body["avisos"] if a["evaluation_id"] == critica)
        self.assertEqual((aviso["criticos"], aviso["prioridades"]["critica"], aviso["source_name"]), (1, 1, "pagos-api"))
        self.assertNotIn(alta, [a["evaluation_id"] for a in body["avisos"]])
        # El lector sin alcance no ve listados; marcar como visto exige poder evaluar.
        lector = self.como("lec.aviso")
        self.assertEqual(lector.call("GET", "/api/avisos")[0], 403)
        self.assertEqual(lector.call("POST", f"/api/avisos/{critica}/visto")[0], 403)
        status, visto = analista.call("POST", f"/api/avisos/{critica}/visto")
        self.assertEqual((status, visto["visto_por"]), (200, "ana.aviso"))
        self.assertEqual(analista.call("POST", f"/api/avisos/{critica}/visto")[0], 400)
        self.assertNotIn(critica, [a["evaluation_id"] for a in analista.call("GET", "/api/avisos")[1]["avisos"]])
        eventos = {(e["action"], e["resource"]): e for e in self.admin.call("GET", "/api/audit")[1]["events"]}
        self.assertIn(("aviso.critico", critica), eventos)
        self.assertEqual(eventos[("aviso.visto", critica)]["actor"], "ana.aviso")

    def test_webhook_manda_resumen_sin_evidencia_y_no_expone_la_url(self):
        url = "https://hooks.ejemplo.test/servicio/" + TOKEN
        self.assertEqual(self.admin.call("POST", "/api/settings/avisos", {"webhook": "http://hooks.ejemplo.test/x"})[0], 400)
        self.assertEqual(self.admin.call("POST", "/api/settings/avisos", {"webhook": "https://u:p@hooks.ejemplo.test/x"})[0], 400)
        self.assertEqual(self.como("ana.aviso").call("POST", "/api/settings/avisos", {"webhook": url})[0], 403)
        status, ajustes = self.admin.call("POST", "/api/settings/avisos", {"webhook": url})
        self.assertEqual((status, ajustes["webhook_configurado"], ajustes["webhook_host"]), (200, True, "hooks.ejemplo.test"))
        self.assertNotIn(TOKEN, json.dumps(self.admin.call("GET", "/api/settings/avisos")[1]))
        eid = self.evaluacion("CRITICAL")
        avisos.detectar()
        enviados = []
        with patch.object(avisos, "_post", side_effect=lambda destino, cuerpo: enviados.append((destino, cuerpo)) or 200):
            avisos.enviar_pendientes()
            avisos.enviar_pendientes()  # Ya enviado: no se repite.
        cuerpo = next(c for d, c in enviados if c["evaluacion"] == eid)
        self.assertEqual(sum(c["evaluacion"] == eid for _d, c in enviados), 1)
        self.assertEqual(enviados[0][0], url)
        self.assertIn("1 hallazgo crítico en pagos-api (main)", cuerpo["text"])
        texto = json.dumps(cuerpo)
        for evidencia in ("infra/main.tf", "aws_s3_bucket", "AVD-AWS-0086"):
            self.assertNotIn(evidencia, texto)
        self.assertEqual(avisos.de_evaluacion(eid)["canal"], "enviado")
        auditoria = json.dumps(self.admin.call("GET", "/api/audit")[1]["events"])
        self.assertNotIn(TOKEN, auditoria)
        self.assertIn("aviso.webhook", auditoria)
        self.assertEqual(self.admin.call("POST", "/api/settings/avisos", {"webhook": ""})[1]["webhook_configurado"], False)

    def test_webhook_caido_reintenta_hasta_tres_veces(self):
        self.admin.call("POST", "/api/settings/avisos", {"webhook": "https://hooks.ejemplo.test/" + TOKEN})
        eid = self.evaluacion("CRITICAL")
        avisos.detectar()
        with patch.object(avisos, "_post", side_effect=OSError("sin red")) as post:
            for _ in range(5):
                avisos.enviar_pendientes()
        self.assertEqual(sum(c.args[1]["evaluacion"] == eid for c in post.call_args_list), avisos.INTENTOS)
        aviso = avisos.de_evaluacion(eid)
        self.assertEqual((aviso["canal"], aviso["intentos"], aviso["canal_detalle"]), ("error", 3, "OSError"))
        self.admin.call("POST", "/api/settings/avisos", {"webhook": ""})


if __name__ == "__main__":
    unittest.main()
