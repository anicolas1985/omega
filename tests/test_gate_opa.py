"""Gate OPA (especificación v1, §6): policies/omega_gate.rego desde el Core, el ejecutor de curl y el cliente CI."""
import importlib.util
import os
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

from omega import gate
from omega.curls import cliente, variables

RAIZ = Path(__file__).resolve().parents[1]
HAY_OPA = shutil.which(os.environ.get("OMEGA_OPA", "opa")) is not None


@unittest.skipUnless(HAY_OPA, "OPA no instalado (la CI lo instala con .github/actions/opa)")
class GateOpaTest(unittest.TestCase):
    def test_sonda_http_y_metadata_se_rechazan(self):
        motivos = gate.evaluar({"kind": "probe", "url": "http://169.254.169.254/latest", "allowlist": ["169.254.169.254"],
                                "timeout_s": 5, "headers": []})
        self.assertIn("la URL debe usar https://", motivos)
        self.assertTrue(any("169.254.0.0/16" in m for m in motivos), motivos)
        self.assertEqual(gate.codigo(motivos), gate.VIOLACION)

    def test_ejecutor_no_abre_red_si_el_gate_rechaza(self):
        pedido = {"metodo": "GET", "url": "http://127.0.0.1:9/", "cabeceras": [["Authorization", "Bearer abc"]]}
        with patch.object(cliente, "ejecutar", side_effect=AssertionError("no debía salir el pedido")):
            with self.assertRaises(cliente.ErrorCliente) as ctx:
                variables._con_gate(pedido, ["127.0.0.1:9"])
        self.assertEqual(ctx.exception.codigo, "politica")
        self.assertIn("https", str(ctx.exception))
        self.assertIn("Authorization", str(ctx.exception))

    def test_cliente_ci_usa_codigo_2_para_violacion(self):
        spec = importlib.util.spec_from_file_location("omega_ci", RAIZ / "ops/omega/omega-ci.py")
        omega_ci = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(omega_ci)
        rep = {"state": "succeeded", "status": "completa",
               "findings": [{"severity": "critica", "rule": "r"}]}
        with patch.dict(os.environ, {"RUNNER_TEMP": self.enterContext(__import__("tempfile").TemporaryDirectory())}):
            self.assertEqual(omega_ci.gate(rep, "alta"), 2)
            self.assertEqual(omega_ci.gate(rep, None), 0)
            self.assertTrue((Path(os.environ["RUNNER_TEMP"]) / "manifest.run.json").is_file())
        self.assertEqual(omega_ci.gate({**rep, "status": "parcial"}, "alta"), 1)

    def test_decision_de_la_consola_coincide_con_el_cliente_ci(self):
        rep = {"state": "succeeded", "status": "completa", "findings": [{"severity": "critica", "rule": "r"}]}
        self.assertEqual(gate.decision(rep, "ev-x", "alta")["exit_code"], gate.VIOLACION)
        self.assertEqual(gate.decision({**rep, "findings": []}, "ev-x", "alta"), {"exit_code": gate.PASA, "deny": []})
        self.assertEqual(gate.decision({**rep, "state": "partial"}, "ev-x", "alta")["exit_code"], gate.ERROR_TECNICO)


class GateSinOpaTest(unittest.TestCase):
    def test_sin_opa_es_error_tecnico_y_no_aprueba(self):
        with patch.object(gate, "OPA", "/no/existe/opa"):
            with self.assertRaises(gate.ErrorGate):
                gate.evaluar({"kind": "probe"})
            with patch.object(cliente, "ejecutar", side_effect=AssertionError("no debía salir el pedido")):
                with self.assertRaises(cliente.ErrorCliente) as ctx:
                    variables._con_gate({"url": "https://ejemplo.com/"}, ["ejemplo.com"])
        self.assertEqual(ctx.exception.codigo, "politica")
        rep = {"state": "succeeded", "status": "completa", "findings": []}
        with patch.object(gate, "OPA", "/no/existe/opa"):
            self.assertEqual(gate.decision(rep, "ev-x", "alta")["exit_code"], gate.ERROR_TECNICO)


if __name__ == "__main__":
    unittest.main()
