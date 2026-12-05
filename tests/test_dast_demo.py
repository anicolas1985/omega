"""La demostración de DAST: el plan es válido y el veredicto sale como se espera (validado/descartado)."""
import http.server
import json
import sys
import threading
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "ops" / "dast"))
sys.path.insert(0, str(RAIZ / "ops" / "dast" / "demo"))
import arnes  # noqa: E402
import app  # noqa: E402


class Demo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servidor = http.server.ThreadingHTTPServer(("127.0.0.1", 0), app.Demo)
        cls.base = f"http://127.0.0.1:{cls.servidor.server_address[1]}"
        threading.Thread(target=cls.servidor.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()
        cls.servidor.server_close()

    def test_el_plan_de_demostracion_es_valido(self):
        plan = json.loads((RAIZ / "ops" / "dast" / "demo" / "plan.json").read_text(encoding="utf-8"))
        arnes.validar_plan(plan)

    def test_eco_se_valida_y_seguro_se_descarta(self):
        plan = json.loads((RAIZ / "ops" / "dast" / "demo" / "plan.json").read_text(encoding="utf-8"))
        por_id = {r["hallazgo"]: r["estado"] for r in arnes.ejecutar(plan, self.base)}
        self.assertEqual(por_id, {"DEMO-xss-eco": "validado", "DEMO-xss-seguro": "descartado"})


if __name__ == "__main__":
    unittest.main()
