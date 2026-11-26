import io
import os
import sqlite3
import tarfile
import tempfile
import unittest
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from omega_v2 import data
from omega_v2.v3 import source


def zip_grande(path: Path, megas: int) -> None:
    """ZIP sin compresión con contenido aleatorio, para que ocupe cerca de `megas` MiB."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED, allowZip64=True) as z:
        with z.open("grande/datos.bin", "w", force_zip64=True) as f:
            for _ in range(megas):
                f.write(os.urandom(1024 * 1024))
        z.writestr("app.py", "print(1)")


class ZipGrande(unittest.TestCase):
    def test_limites_nuevos(self):
        self.assertEqual(data.MAX_ZIP, 600 * 1024 * 1024)
        self.assertEqual(data.MAX_UNZIPPED, 2 * 1024 * 1024 * 1024)
        self.assertEqual(data.RETENCION_DIAS, 7)

    def test_acepta_zip_de_mas_de_20_mib_en_disco(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            temp = data.temp_input()
            zip_grande(temp, 25)
            self.assertGreater(temp.stat().st_size, 20 * 1024 * 1024)
            data.validate_zip(temp)
            src = data.store_file(temp)
            self.assertFalse(temp.exists())
            self.assertTrue((Path(tmp) / "inputs" / (src + ".zip")).is_file())

    def test_rechaza_zip_sobre_el_limite(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)), \
             patch.object(data, "MAX_ZIP", 1024 * 1024):
            data.initialize()
            temp = data.temp_input()
            zip_grande(temp, 2)
            with self.assertRaises(ValueError):
                data.validate_zip(temp)

    def test_retencion_borra_entradas_viejas(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            viejo_tmp = data.temp_input()
            zip_grande(viejo_tmp, 1)
            viejo = data.store_file(viejo_tmp)
            nuevo_tmp = data.temp_input()
            zip_grande(nuevo_tmp, 1)
            nuevo = data.store_file(nuevo_tmp)
            hace_8_dias = (datetime.now(UTC) - timedelta(days=8)).isoformat()
            con = sqlite3.connect(Path(tmp) / "omega-v2.sqlite3")
            con.execute("UPDATE inputs SET created=? WHERE id=?", (hace_8_dias, viejo))
            con.commit()
            con.close()
            borrados = data.prune_inputs()
            self.assertEqual(borrados, 1)
            self.assertFalse((Path(tmp) / "inputs" / (viejo + ".zip")).exists())
            self.assertTrue((Path(tmp) / "inputs" / (nuevo + ".zip")).exists())

    def test_tar_gz_grande_en_disco(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            archivo = Path(tmp) / "origen.tar.gz"
            with tarfile.open(archivo, "w:gz") as t:
                contenido = os.urandom(3 * 1024 * 1024)
                info = tarfile.TarInfo("proyecto/datos.bin")
                info.size = len(contenido)
                t.addfile(info, io.BytesIO(contenido))
                py = b"print(1)"
                info2 = tarfile.TarInfo("proyecto/app.py")
                info2.size = len(py)
                t.addfile(info2, io.BytesIO(py))
            resultado = source.inspect_file(archivo, "application/gzip")
            ruta = Path(tmp) / "inputs" / (resultado["input_id"] + ".zip")
            self.assertTrue(ruta.is_file())
            with zipfile.ZipFile(ruta) as z:
                self.assertEqual(sorted(z.namelist()), ["proyecto/app.py", "proyecto/datos.bin"])
                self.assertEqual(z.getinfo("proyecto/datos.bin").file_size, 3 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
