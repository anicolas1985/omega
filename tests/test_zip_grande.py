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

from omega import data
from omega.web import source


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

    def test_misma_carga_no_se_reutiliza(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            original = data.temp_input()
            zip_grande(original, 2)
            contenido = original.read_bytes()
            primera = data.store_file(original)
            repetida = data.temp_input()
            repetida.write_bytes(contenido)
            segunda = data.store_file(repetida)
            self.assertNotEqual(primera, segunda)
            self.assertEqual(len(list((Path(tmp) / "inputs").glob("*.zip"))), 2)

    def test_purge_input_borra_el_archivo_y_conserva_el_registro(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            origen = data.temp_input()
            zip_grande(origen, 2)
            entrada = data.store_file(origen)
            eid = data.create(entrada, "normal")
            self.assertTrue(data.purge_input(eid))
            self.assertFalse((Path(tmp) / "inputs" / (entrada + ".zip")).exists())
            self.assertFalse(data.purge_input(eid))

    def test_archivo_distinto_no_se_reutiliza(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            uno, dos = data.temp_input(), data.temp_input()
            zip_grande(uno, 1)
            zip_grande(dos, 1)
            self.assertNotEqual(data.store_file(uno), data.store_file(dos))
            self.assertEqual(len(list((Path(tmp) / "inputs").glob("*.zip"))), 2)

    def test_entrada_de_git_no_se_reutiliza(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as z:
                z.writestr("app.py", "print(1)")
            desde_git = data.store_input(buffer.getvalue())
            with data.connect() as con:
                con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)",
                            (desde_git, "https://github.com/org/repo", "a" * 40, "main"))
            subida = data.temp_input()
            subida.write_bytes(buffer.getvalue())
            self.assertNotEqual(data.store_file(subida), desde_git)

    def test_inventario_lee_el_zip_desde_disco(self):
        from omega import source_map
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            temp = data.temp_input()
            with zipfile.ZipFile(temp, "w") as z:
                z.writestr("app/api.py", "@app.get('/salud')\ndef salud():\n    return 'ok'\n")
            eid = data.create(data.store_file(temp), "normal")
            with patch.object(data, "input_bytes", side_effect=AssertionError("no cargar el ZIP en memoria")):
                inventario = source_map.inventory(eid)
                with data.open_input(eid) as archivo:
                    self.assertEqual(archivo.namelist(), ["app/api.py"])
            self.assertEqual([e["ruta"] for e in inventario["endpoints"]], ["/salud"])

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


class EntradasDudosas(unittest.TestCase):
    def test_zip_con_entradas_duplicadas_se_rechaza(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as z, patch("warnings.warn"):
            z.writestr("app/a.py", "uno")
            z.writestr("app/a.py", "dos")
        with self.assertRaisesRegex(data.EntradaInvalida, "duplicadas"):
            data.validate_zip(buffer.getvalue())

    def _tar(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as t:
            info = tarfile.TarInfo("app/a.py")
            info.size = 3
            t.addfile(info, io.BytesIO(b"uno"))
        return buffer.getvalue()

    def test_tar_gz_corrupto_es_entrada_invalida(self):
        for malo in (b"no es gzip", self._tar()[:30]):
            with self.subTest(largo=len(malo)), self.assertRaisesRegex(data.EntradaInvalida, "tar.gz inválido"):
                source.tar_to_zip(malo)

    def test_disco_lleno_no_se_disfraza_de_archivo_invalido(self):
        with patch("shutil.copyfileobj", side_effect=OSError(28, "No space left on device")), \
                self.assertRaises(OSError) as error:
            source.tar_to_zip(self._tar())
        self.assertNotIsInstance(error.exception, data.EntradaInvalida)
