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


if __name__ == "__main__":
    unittest.main()
