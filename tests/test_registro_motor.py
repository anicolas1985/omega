import unittest

from omega import registro_motor


class RegistroMotor(unittest.TestCase):
    def test_conserva_solo_las_ultimas_lineas(self):
        texto = "\n".join(f"linea {n}" for n in range(100))
        salida = registro_motor.limpiar(texto).splitlines()
        self.assertEqual(len(salida), registro_motor.LINEAS)
        self.assertEqual(salida[-1], "linea 99")

    def test_tapa_secretos(self):
        salida = registro_motor.limpiar('error al leer password = "SuperClaveMuyLarga123456"')
        self.assertNotIn("SuperClaveMuyLarga123456", salida)

    def test_quita_colores_y_caracteres_de_control(self):
        salida = registro_motor.limpiar("\x1b[31mfallo\x1b[0m\x00 grave\x07")
        self.assertEqual(salida, "fallo grave")

    def test_acota_el_largo_de_linea_y_total(self):
        salida = registro_motor.limpiar("\n".join("x" * 1000 for _ in range(50)))
        self.assertLessEqual(len(salida), registro_motor.LARGO_TOTAL)
        self.assertTrue(all(len(linea) <= registro_motor.LARGO_LINEA for linea in salida.splitlines()))

    def test_texto_vacio(self):
        self.assertEqual(registro_motor.limpiar(""), "")
        self.assertEqual(registro_motor.limpiar(None), "")


if __name__ == "__main__":
    unittest.main()
