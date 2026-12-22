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

    def test_ca_bundle_se_valida_como_ruta_de_archivo(self):
        self.assertFalse([p for p in recargar().errores("core") if "OMEGA_CA_BUNDLE" in p])
        with tempfile.TemporaryDirectory() as tmp:
            pem = Path(tmp) / "ca.pem"
            pem.write_text("x")
            self.assertEqual(recargar(OMEGA_CA_BUNDLE=str(pem)).errores("core"), [])
            for malo in ("ca.pem", str(Path(tmp) / "no-existe.pem"), tmp):
                problemas = " ".join(recargar(OMEGA_CA_BUNDLE=malo).errores("core"))
                self.assertIn("OMEGA_CA_BUNDLE", problemas, malo)
            self.assertEqual(recargar(OMEGA_CA_BUNDLE=str(Path(tmp) / "no-existe.pem")).errores("worker"), [])

    def test_la_variable_de_tokens_ya_no_se_acepta(self):
        # Los tokens de Git pasaron a un Secret que se carga en Ajustes: la variable en texto plano se rechaza.
        with patch.dict(os.environ, {"OMEGA_SCHEDULE_GIT_TOKENS": '{"https://github.com/a/b": "t"}'}):
            self.assertIn("OMEGA_SCHEDULE_GIT_TOKENS ya no se usa", " ".join(config.avisos("core")))
            self.assertEqual(config.errores("core"), [])  # avisa, pero no impide arrancar
        self.assertFalse(hasattr(config, "schedule_git_tokens"))

    def test_aviso_de_proxies_en_produccion(self):
        with patch.dict(os.environ, {}, clear=True):
            c = recargar(OMEGA_PROFILE="production")
            self.assertIn("OMEGA_PROXIES_CONFIABLES", " ".join(c.avisos("core")))
            self.assertEqual(c.errores("core"), [])  # avisa, pero no impide arrancar
            self.assertNotIn("OMEGA_PROXIES_CONFIABLES", " ".join(c.avisos("worker")))
            c = recargar(OMEGA_PROFILE="production", OMEGA_PROXIES_CONFIABLES="10.244.0.0/16")
            self.assertEqual(c.avisos("core"), [])
            self.assertEqual(recargar().avisos("core"), [])  # perfil local: sin aviso

    def test_cookie_de_produccion(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(recargar().COOKIE_SECURE)
            self.assertTrue(recargar(OMEGA_PROFILE="production").COOKIE_SECURE)
            c = recargar(OMEGA_PROFILE="production", OMEGA_COOKIE_SECURE="0")
            self.assertIn("OMEGA_COOKIE_SECURE", " ".join(c.errores("core")))
            self.assertTrue(recargar(OMEGA_PROFILE="prodution").errores("core"))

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
