import unittest
from escaner.pii_presidio import cuit_valido, cbu_valido
from escaner.procesamiento import normalizar_presidio


class TestPII(unittest.TestCase):
    def test_cuit_valido(self):
        self.assertTrue(cuit_valido("20-12345678-6"))
        self.assertFalse(cuit_valido("20-12345678-5"))
        self.assertFalse(cuit_valido("20-12345678"))

    def test_cbu_valido(self):
        # Valores sintéticos con verificadores válidos.
        self.assertTrue(cbu_valido("0000000000000000000000"))
        self.assertFalse(cbu_valido("0000000100000000000000"))

    def test_normalizacion_sin_valor(self):
        bruto = {"resultados": [{"entidad": "AR_DNI", "archivo": "src/demo.py",
                                   "linea": 9, "score": .7}]}
        hallazgos = normalizar_presidio(bruto, "/repo")
        self.assertEqual(len(hallazgos), 1)
        h = hallazgos[0]
        self.assertEqual(h.tipo, "datos")
        self.assertEqual(h.severidad, "info")
        self.assertEqual(h.archivo, "src/demo.py")
        self.assertEqual(h.linea, 9)
        self.assertEqual(h.herramientas, ("presidio",))

    def test_no_valor_en_salida(self):
        bruto = {"resultados": [{"entidad": "EMAIL_ADDRESS", "archivo": "x.txt",
                                   "linea": 1, "valor": "privado@example.invalid"}]}
        h = normalizar_presidio(bruto, "/repo")[0]
        self.assertNotIn("privado@example.invalid", repr(h))

    def test_rutas_pii_inseguras_se_descartan(self):
        bruto = {"resultados": [
            {"entidad": "AR_DNI", "archivo": "../secretos.txt", "linea": 1},
            {"entidad": "AR_DNI", "archivo": "/etc/passwd", "linea": 1},
            {"entidad": "AR_DNI", "archivo": "data/ok.txt", "linea": 2},
        ]}
        hallazgos = normalizar_presidio(bruto, "/repo")
        self.assertEqual(len(hallazgos), 1)
        self.assertEqual(hallazgos[0].archivo, "data/ok.txt")

    def test_no_exponer_valor_en_fragmentos_adyacentes(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from escaner.estructura import fragmentos
        from escaner.modelo import Hallazgo
        import json
        with TemporaryDirectory() as d:
            raiz = Path(d)
            (raiz / "demo.py").write_text("correo=prueba@example.com\\nprint('ok')\\n")
            pii = Hallazgo(tipo="datos", regla="PRESIDIO_EMAIL_ADDRESS",
                           titulo="Posible dato personal: EMAIL_ADDRESS",
                           severidad="info", herramientas=("presidio",),
                           archivo="demo.py", linea=1)
            sast = Hallazgo(tipo="sast", regla="SAST_DEMO", titulo="Demo",
                            severidad="baja", herramientas=("semgrep",),
                            archivo="demo.py", linea=2)
            salida = fragmentos(raiz, [sast, pii])
            self.assertNotIn("prueba@example.com", json.dumps(salida))
            self.assertTrue(salida)

    def test_límites_marcan_cobertura_parcial(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from types import SimpleNamespace
        from escaner import pii_presidio
        class SinResultados:
            def analyze(self, **kwargs):
                return []
        with TemporaryDirectory() as d:
            raiz = Path(d)
            (raiz / "pequeno.txt").write_text("ok")
            (raiz / "grande.txt").write_text("x" * 500)
            with patch.object(pii_presidio, "MAX_ARCHIVO", 100):
                resultado = pii_presidio.escanear(raiz, SinResultados())
            self.assertEqual(resultado["omitidos"], 1)
            self.assertTrue(resultado["truncado"])



if __name__ == "__main__":
    unittest.main()
