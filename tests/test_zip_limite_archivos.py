import io
import unittest
import zipfile
from unittest.mock import patch

from omega import data
from omega.data import EntradaInvalida


def zip_con(archivos: int, directorios: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for i in range(directorios):
            z.writestr(f"d{i}/", b"")
        for i in range(archivos):
            z.writestr(f"f{i}.py", b"")
    return buf.getvalue()


class LimiteArchivosZip(unittest.TestCase):
    def test_cuenta_solo_archivos(self):
        data.validate_zip(zip_con(9000, 2000))

    def test_archivo_vacio_cuenta_como_archivo(self):
        with self.assertRaisesRegex(EntradaInvalida, "10001 archivos; el máximo es 10000"):
            data.validate_zip(zip_con(10001, 0))

    def test_exactamente_el_limite_pasa(self):
        data.validate_zip(zip_con(10000, 500))

    def test_zip_sin_entradas_o_solo_directorios_esta_vacio(self):
        for blob in (zip_con(0, 0), zip_con(0, 5)):
            with self.assertRaisesRegex(EntradaInvalida, "El ZIP está vacío"):
                data.validate_zip(blob)

    def test_tope_de_entradas_totales(self):
        with patch.object(data, "MAX_ENTRADAS_ZIP", 10), \
                self.assertRaisesRegex(EntradaInvalida, "11 entradas; el máximo es 10"):
            data.validate_zip(zip_con(1, 10))

    def test_controles_de_seguridad_siguen(self):
        for nombre in ("../x.py", "/abs.py", "C:/x.py"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr(nombre, "x")
            with self.assertRaises(EntradaInvalida):
                data.validate_zip(buf.getvalue())


if __name__ == "__main__":
    unittest.main()
