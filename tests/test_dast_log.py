"""Comprobación de dato sensible en log: el canario enviado debe aparecer en el log de la aplicación."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "ops" / "dast"))
from omega import dast_plan  # noqa: E402
import arnes  # noqa: E402

LINEA = "const clave = req.body.password; console.log('login', clave);"
FORMULARIO = {"metodo": "POST", "formulario": True}


class Comprobacion(unittest.TestCase):
    def test_dato_sensible_envia_un_canario_y_lo_confirma_en_el_log(self):
        h = {"id": "banco.log-dato-sensible#0", "rule": "banco.log-dato-sensible"}
        c = dast_plan.comprobacion(h, LINEA, "/login", FORMULARIO, canario="omega-dast-prueba")
        self.assertEqual(c["metodo"], "POST")
        self.assertEqual(c["cuerpo"], "password=omega-dast-prueba")
        self.assertEqual(c["confirma"], {"en_log": "omega-dast-prueba"})

    def test_sin_parametro_no_hay_plan(self):
        h = {"id": "x#0", "rule": "banco.log-dato-sensible"}
        c = dast_plan.comprobacion(h, "console.log('hola')", "/login", FORMULARIO)
        self.assertIn("parámetro de entrada", c["sin_plan"])

    def test_xss_sigue_confirmando_el_reflejo(self):
        h = {"id": "x#0", "rule": "omega-angular-innerhtml-directo"}
        c = dast_plan.comprobacion(h, "const n = req.body.nombre;", "/buscar", FORMULARIO)
        self.assertEqual(c["confirma"], {"contiene": dast_plan.PAYLOAD_XSS})


class Arnes(unittest.TestCase):
    def comprobacion(self, **extra):
        return {"hallazgo": "h", "metodo": "POST", "ruta": "/login", "cuerpo": "password=omega-dast-prueba",
                "confirma": {"en_log": "omega-dast-prueba"}, **extra}

    def test_validado_si_el_valor_queda_en_el_log(self):
        veredicto, _ = arnes.evaluar(self.comprobacion(), 200, "ok", log="login omega-dast-prueba")
        self.assertEqual(veredicto, "validado")

    def test_descartado_si_el_valor_no_aparece_en_el_log(self):
        veredicto, motivo = arnes.evaluar(self.comprobacion(), 200, "ok", log="login ***")
        self.assertEqual(veredicto, "descartado")
        self.assertIn("log", motivo)

    def test_plan_acepta_en_log_y_rechaza_texto_vacio(self):
        plan = {"hallazgos": [self.comprobacion()]}
        arnes.validar_plan(plan)
        plan["hallazgos"][0]["confirma"] = {"en_log": ""}
        with self.assertRaises(arnes.PlanInvalido):
            arnes.validar_plan(plan)

    def test_ejecutar_lee_el_log_despues_de_la_peticion(self):
        plan = {"hallazgos": [self.comprobacion()]}
        with patch.object(arnes, "peticion", return_value=(200, "ok")):
            res = arnes.ejecutar(plan, "http://127.0.0.1:8080", leer=lambda: "login omega-dast-prueba")
        self.assertEqual(res[0]["estado"], "validado")
        self.assertTrue(res[0]["evidencia"]["en_log"])

    def test_ejecutar_sin_log_queda_descartado(self):
        plan = {"hallazgos": [self.comprobacion()]}
        with patch.object(arnes, "peticion", return_value=(200, "ok")):
            res = arnes.ejecutar(plan, "http://127.0.0.1:8080", leer=lambda: "")
        self.assertEqual(res[0]["estado"], "descartado")


if __name__ == "__main__":
    unittest.main()
