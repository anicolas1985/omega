"""compare-checkov se omite solo cuando el registro dice que la imagen no existe; los demás errores siguen fallando."""
import contextlib
import importlib.util
import io
import subprocess
import unittest
from pathlib import Path
from unittest import mock

RUTA = Path(__file__).resolve().parent.parent / "ops" / "omega" / "compare-checkov.py"
spec = importlib.util.spec_from_file_location("compare_checkov", RUTA)
modulo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(modulo)


def proceso(codigo, stderr=""):
    return subprocess.CompletedProcess(args=[], returncode=codigo, stdout="", stderr=stderr)


class OmisionTests(unittest.TestCase):
    def test_imagen_presente(self):
        with mock.patch.object(modulo.subprocess, "run", return_value=proceso(0)):
            self.assertTrue(modulo.imagen_disponible("r/x@sha256:" + "0" * 64))

    def test_imagen_inexistente_se_omite(self):
        with mock.patch.object(modulo.subprocess, "run", return_value=proceso(1, "Error: manifest unknown: not found")):
            self.assertFalse(modulo.imagen_disponible("r/x@sha256:" + "0" * 64))

    def test_error_de_autenticacion_no_se_oculta(self):
        with mock.patch.object(modulo.subprocess, "run", return_value=proceso(1, "no basic auth credentials")):
            with self.assertRaises(RuntimeError):
                modulo.imagen_disponible("r/x@sha256:" + "0" * 64)

    def test_main_omite_sin_imagen(self):
        with mock.patch.object(modulo, "verify_candidate"), \
             mock.patch.object(modulo.engines, "enabled_images", return_value={}), \
             mock.patch.object(modulo, "run") as correr:
            salida = io.StringIO()
            with contextlib.redirect_stdout(salida):
                modulo.main(modulo.engines.CHECKOV_NATIVE_IMAGE)
            correr.assert_not_called()
        self.assertIn("::warning::Comparación omitida", salida.getvalue())


if __name__ == "__main__":
    unittest.main()
