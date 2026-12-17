"""El validador mínimo tiene que rechazar lo que no cumple, o las pruebas de contrato no valen nada."""
import unittest

from validador_esquemas import validar


class Validador(unittest.TestCase):
    def test_tipos(self):
        self.assertEqual(validar("a", {"type": "string"}), [])
        self.assertTrue(validar(1, {"type": "string"}))
        self.assertTrue(validar(True, {"type": "integer"}))
        self.assertTrue(validar("1", {"type": "boolean"}))
        self.assertTrue(validar({}, {"type": "array"}))

    def test_nullable(self):
        self.assertTrue(validar(None, {"type": "string"}))
        self.assertEqual(validar(None, {"type": "string", "nullable": True}), [])

    def test_enum(self):
        self.assertEqual(validar("a", {"type": "string", "enum": ["a"]}), [])
        self.assertTrue(validar("b", {"type": "string", "enum": ["a"]}))

    def test_required_y_properties(self):
        esquema = {"type": "object", "required": ["x"], "properties": {"x": {"type": "integer"}}}
        self.assertEqual(validar({"x": 1}, esquema), [])
        self.assertTrue(validar({}, esquema))
        self.assertTrue(validar({"x": "1"}, esquema))

    def test_additional_properties(self):
        cerrado = {"type": "object", "properties": {}, "additionalProperties": False}
        self.assertTrue(validar({"y": 1}, cerrado))
        con_esquema = {"type": "object", "additionalProperties": {"type": "integer"}}
        self.assertEqual(validar({"y": 1}, con_esquema), [])
        self.assertTrue(validar({"y": "a"}, con_esquema))
        self.assertEqual(validar({"y": "a"}, {"type": "object"}), [])

    def test_items(self):
        esquema = {"type": "array", "items": {"type": "string"}}
        self.assertEqual(validar(["a"], esquema), [])
        self.assertIn("$[1]", validar(["a", 2], esquema)[0])


if __name__ == "__main__":
    unittest.main()
