import importlib
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from omega import config


def recargar(**env):
    with patch.dict(os.environ, env, clear=False):
        return importlib.reload(config)


class Config(unittest.TestCase):
    def tearDown(self):
        importlib.reload(config)  # vuelve a los valores del entorno real

    def test_valores_por_defecto_validos(self):
        c = recargar()
        self.assertEqual(c.errores("core"), [])
        self.assertEqual(c.errores("worker"), [])

    def test_puerto_y_rsa_invalidos_se_informan(self):
        c = recargar(OMEGA_PORT="ochenta", OMEGA_OIDC_MIN_RSA_BITS="1024")
        problemas = " ".join(c.errores("core"))
        self.assertIn("OMEGA_PORT", problemas)
        self.assertIn("OMEGA_OIDC_MIN_RSA_BITS", problemas)
        with self.assertRaises(SystemExit):
            c.arrancar("core")

    def test_tokens_de_programaciones_mal_formados(self):
        # Es secreto: se lee del entorno al usarlo, por eso se prueba dentro del entorno modificado.
        with patch.dict(os.environ, {"OMEGA_SCHEDULE_GIT_TOKENS": "no es json"}):
            self.assertIn("OMEGA_SCHEDULE_GIT_TOKENS", " ".join(config.errores("core")))
            self.assertEqual(config.schedule_git_tokens(), {})
        with patch.dict(os.environ, {"OMEGA_SCHEDULE_GIT_TOKENS": '{"https://github.com/a/b": "t"}'}):
            self.assertEqual(config.schedule_git_tokens(), {"https://github.com/a/b": "t"})

    def test_datos_debe_ser_ruta_absoluta(self):
        self.assertIn("OMEGA_DATA", " ".join(recargar(OMEGA_DATA="relativa").errores("worker")))

    def test_resumen_no_expone_secretos(self):
        c = recargar(OMEGA_SCHEDULE_GIT_TOKENS='{"https://github.com/a/b": "secreto-123"}')
        self.assertNotIn("secreto-123", c.resumen("core"))
        self.assertNotIn("secreto-123", c.resumen("worker"))


class Latido(unittest.TestCase):
    def test_latir_actualiza_el_archivo(self):
        from omega import worker
        with tempfile.TemporaryDirectory() as tmp:
            archivo = Path(tmp) / "latido"
            with patch.object(worker.config, "WORKER_LATIDO", archivo):
                worker.latir()
                self.assertLess(time.time() - archivo.stat().st_mtime, 5)

    def test_latir_no_falla_si_no_puede_escribir(self):
        from omega import worker
        with patch.object(worker.config, "WORKER_LATIDO", Path("/no/existe/latido")):
            worker.latir()


if __name__ == "__main__":
    unittest.main()
