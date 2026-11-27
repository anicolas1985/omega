import io
import unittest
import zipfile
from unittest.mock import patch

from omega import excepciones


def zip_con(texto: str) -> zipfile.ZipFile:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("app/Main.java", texto)
    return zipfile.ZipFile(io.BytesIO(buffer.getvalue()))


def hallazgo():
    return {"id": "h1", "path": "app/Main.java", "line": 2, "capability": "SAST"}


class Huella(unittest.TestCase):
    def huella(self, texto):
        with patch("omega.excepciones.data.open_input", return_value=zip_con(texto)):
            return excepciones.huellas("ev-x", [hallazgo()]).get("h1")

    def test_los_espacios_no_cambian_la_huella(self):
        self.assertEqual(self.huella("a\nx = 1;\nb"), self.huella("a\n   x   =  1;  \nb"))

    def test_cambiar_la_linea_cambia_la_huella(self):
        self.assertNotEqual(self.huella("a\nx = 1;\nb"), self.huella("a\nx = 2;\nb"))

    def test_el_espacio_dentro_de_un_literal_si_cambia_la_huella(self):
        self.assertNotEqual(self.huella('a\npassword = "abc def";\nb'), self.huella('a\npassword = "abc  def";\nb'))
        self.assertEqual(self.huella('a\npassword = "abc def";\nb'), self.huella('a\n  password   =   "abc def";\nb'))

    def test_cambiar_otra_linea_no_cambia_la_huella(self):
        self.assertEqual(self.huella("a\nx = 1;\nb"), self.huella("otra\nx = 1;\nc"))

    def test_sin_zip_no_hay_huella(self):
        with patch("omega.excepciones.data.open_input", side_effect=OSError):
            self.assertEqual(excepciones.huellas("ev-x", [hallazgo()]), {})

    def test_sca_no_lleva_huella(self):
        with patch("omega.excepciones.data.open_input", return_value=zip_con("a\nb\n")):
            self.assertEqual(excepciones.huellas("ev-x", [{**hallazgo(), "capability": "SCA"}]), {})


class AplicarConHuella(unittest.TestCase):
    def aplicar(self, huella_excepcion, huella_hallazgo):
        activa = {"id": "exc-1", "expires": "2027-01-01", "decided_by": "ana", "reason": "motivo largo", "huella": huella_excepcion}
        f = {"id": "h1", "huella": huella_hallazgo}
        with patch.object(excepciones, "vigentes", return_value={"h1": activa}):
            total = excepciones.aplicar("repo", [f])
        return total, f

    def test_misma_huella_exceptua(self):
        total, f = self.aplicar("aaa", "aaa")
        self.assertEqual(total, 1)
        self.assertFalse(f["exceptuado"]["sin_huella"])

    def test_huella_distinta_no_exceptua(self):
        total, f = self.aplicar("aaa", "bbb")
        self.assertEqual(total, 0)
        self.assertIn("El código cambió", f["excepcion_sin_efecto"])

    def test_con_huella_y_sin_codigo_para_verificar_no_exceptua(self):
        total, f = self.aplicar("aaa", None)
        self.assertEqual(total, 0)
        self.assertIn("No se pudo verificar", f["excepcion_sin_efecto"])
        self.assertNotIn("exceptuado", f)

    def test_excepcion_sin_huella_se_aplica_y_se_marca(self):
        total, f = self.aplicar(None, "bbb")
        self.assertEqual(total, 1)
        self.assertTrue(f["exceptuado"]["sin_huella"])


if __name__ == "__main__":
    unittest.main()
