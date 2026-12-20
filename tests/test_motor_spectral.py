"""Spectral (openapi, especificación v1 §7): especificaciones detectadas, hallazgos normalizados y skipped sin spec."""
import importlib.util
import os
import shutil
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("openapi_motor", RAIZ / "motores/adicionales/openapi.py")
openapi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(openapi)
BINARIO = os.environ.get("OMEGA_SPECTRAL") or shutil.which("spectral")


class SpectralTest(unittest.TestCase):
    def test_detecta_solo_especificaciones(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "api.yaml").write_text("openapi: 3.0.0\ninfo: {}\n")
            (repo / "legacy.json").write_text('{"swagger": "2.0"}')
            (repo / "config.yaml").write_text("nombre: x\n")
            (repo / "node_modules").mkdir()
            (repo / "node_modules/otra.yaml").write_text("openapi: 3.0.0\n")
            self.assertEqual([p.name for p in openapi.especificaciones(repo)], ["api.yaml", "legacy.json"])

    def test_sin_especificacion_queda_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = openapi.correr_spectral(Path("/no/existe"), Path(tmp), Path(tmp))
        self.assertEqual(a["skipped"], openapi.SIN_SPEC)
        self.assertEqual(a["findings"], [])

    def test_normaliza_resultados(self):
        repo = Path("/repo")
        h = openapi.normalizar([{"code": "info-contact", "message": "m", "severity": 1, "source": "/repo/api/v1.yaml",
                                 "range": {"start": {"line": 3}}}], repo)
        self.assertEqual(h, [{"rule": "spectral/info-contact", "message": "m", "severity": "media",
                              "path": "api/v1.yaml", "line": 4}])

    @unittest.skipUnless(BINARIO, "spectral no instalado (OMEGA_SPECTRAL)")
    def test_binario_real_sobre_la_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = openapi.correr_spectral(Path(BINARIO), RAIZ / "tests/fixtures_openapi", Path(tmp))
        self.assertEqual(a["specs"], ["openapi.yaml"])
        self.assertIn("spectral/info-contact", {f["rule"] for f in a["findings"]})


if __name__ == "__main__":
    unittest.main()
