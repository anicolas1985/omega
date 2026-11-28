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

    def test_no_deja_secretos_en_lineas_tipicas_de_un_motor_que_falla(self):
        # (línea del registro, secreto que no puede quedar a la vista; de los largos quedan como mucho 4 caracteres)
        casos = [
            ("Finding: aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG"),
            ("secret detected AKIAIOSFODNN7EXAMPLE in config.py", "AKIAIOSFODNN7EXAMPLE"),
            ("fatal: could not read from https://oauth2:ghp_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5@github.com/a/b.git",
             "fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"),
            ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
             "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
            ("MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw", "u1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6"),
            ('{"password": "hunter2hunter2"}', "hunter2hunter2"),
            ("DB_PASSWORD=abc123secretvalue", "abc123secretvalue"),
            ("token xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx rejected", "AbCdEfGhIjKlMnOpQrStUvWx"),
            ("//registry.npmjs.org/:_authToken=npm_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", "AbCdEfGhIjKlMnOpQrStUvWxYz"),
            # Contraseñas en URL: se tapan enteras aunque sean cortas.
            ("could not connect postgresql://admin:S3cr3tP4ssw0rd@db:5432/app", "S3cr3tP4ssw0rd"),
            ("mysql://root:hunter22@10.0.0.5/db", "hunter22"),
            ("redis://:Sup3rS3cr3t@cache:6379/0", "Sup3rS3cr3t"),
            ("https://user:p4ss@internal.example/repo.git", "p4ss@"),
            # Argumentos de línea de comandos.
            ("java -jar app.jar --password Pa55w0rdLargo", "Pa55w0rdLargo"),
            ("cli --token=abcdef123456 --verbose", "abcdef123456"),
            ("mysql -uroot -pS3cretPw db", "S3cretPw"),
            ('mysql -p"abc defghijk" db', "defghijk"),
            ("mysql -p'abc defghijk' db", "defghijk"),
            ('cli --password "frase con espacios" --verbose', "con espacios"),
        ]
        for linea, secreto in casos:
            with self.subTest(linea=linea):
                self.assertNotIn(secreto, registro_motor.limpiar(linea))

    def test_lo_que_no_es_secreto_queda_legible(self):
        self.assertEqual(registro_motor.limpiar("gcc -pthread -O2 -print main.c"), "gcc -pthread -O2 -print main.c")
        self.assertEqual(registro_motor.limpiar("postgresql://db:5432/app sin usuario"), "postgresql://db:5432/app sin usuario")
        self.assertIn("db:5432/app", registro_motor.limpiar("postgresql://admin:clave@db:5432/app"))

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
