import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from escaner.config import Instalacion, en_contenedor, instalacion_actual
from escaner.ejecucion import armar_comando, crear_entorno
from escaner.pipeline import variables_herramientas


class ModoContenedor(unittest.TestCase):
    def test_rutas_por_defecto_sin_variables(self):
        with mock.patch.dict(os.environ, {"SECOPS_HOME": "/opt/x"}, clear=True):
            inst = instalacion_actual()
        self.assertEqual(inst.cache, Path("/opt/x/cache"))
        self.assertEqual(inst.bases, Path("/opt/x/cache"))
        self.assertEqual(inst.trabajo, Path("/opt/x/trabajo"))
        self.assertFalse(inst.trabajo_propio)

    def test_rutas_desde_variables(self):
        entorno = {"SECOPS_HOME": "/opt/secops", "SECOPS_BASES": "/bases", "SECOPS_CACHE": "/bases/cache",
                   "SECOPS_TRABAJO": "/trabajo"}
        with mock.patch.dict(os.environ, entorno, clear=True):
            inst = instalacion_actual()
        self.assertEqual(inst.bases, Path("/bases"))
        self.assertEqual(inst.cache, Path("/bases/cache"))
        self.assertEqual(inst.trabajo, Path("/trabajo"))

    def test_trabajo_propio_exige_escritura(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(Instalacion(Path("/opt/x"), dir_trabajo=Path(tmp)).trabajo_propio)
        self.assertFalse(Instalacion(Path("/opt/x"), dir_trabajo=Path("/no/existe")).trabajo_propio)

    def test_caches_de_trivy_y_grype_en_bases(self):
        inst = Instalacion(Path("/opt/secops"), dir_bases=Path("/bases"))
        variables = variables_herramientas(inst, Path("/trabajo/x/home"))
        self.assertEqual(variables["TRIVY_CACHE_DIR"], "/bases/trivy")
        self.assertEqual(variables["GRYPE_DB_CACHE_DIR"], "/bases/grype")
        self.assertEqual(variables["TMPDIR"], "/trabajo/x/home/tmp")

    def test_sin_usuario_no_usa_runuser(self):
        with tempfile.TemporaryDirectory() as tmp:
            entorno = crear_entorno(None, {"PATH": "/usr/bin:/bin"}, Path(tmp), verbose=False)
        self.assertIsNone(entorno.runuser)
        comando = armar_comando(["trivy", "fs", "."], entorno)
        self.assertEqual(comando[0], entorno.prlimit)
        self.assertEqual(comando[-3:], ["trivy", "fs", "."])

    def test_marca_de_contenedor(self):
        with mock.patch.dict(os.environ, {"SECOPS_CONTENEDOR": "1"}):
            self.assertTrue(en_contenedor())
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(en_contenedor())


if __name__ == "__main__":
    unittest.main()
