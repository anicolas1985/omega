"""Semgrep vuelve a ser solo Semgrep: sin Opengrep ni envoltorio, y las reglas de flujos viven en el motor Opengrep."""
import re
import unittest
from pathlib import Path

import yaml

from omega import engines

RAIZ = Path(__file__).resolve().parent.parent


def ids(ruta):
    return {r["id"] for r in yaml.safe_load((RAIZ / ruta).read_text())["rules"]}


class SemgrepSoloTest(unittest.TestCase):
    def test_semgrep_usa_la_imagen_oficial_sin_opengrep_ni_envoltorio(self):
        self.assertFalse((RAIZ / "motores/semgrep/Dockerfile").exists())
        self.assertTrue(engines.SEMGREP_NATIVE_PATTERN.fullmatch(engines.enabled_images()["semgrep"]))
        self.assertFalse((RAIZ / "motores/semgrep/omega_semgrep.py").exists())
        self.assertFalse((RAIZ / "motores/semgrep/reglas-flujos.yml").exists())

    def test_las_reglas_viajan_en_el_volumen_y_en_el_backend(self):
        # La imagen oficial no trae reglas: el backend las copia y el Job de transferencia las escribe en /salida.
        dockerfile = (RAIZ / "Dockerfile").read_text()
        self.assertIn("COPY motores/semgrep/reglas.yml motores/semgrep/reglas-ruidosas.yml /opt/omega/motores/semgrep/", dockerfile)
        self.assertIn("reglas_omega.yml", (RAIZ / "omega/transfer.py").read_text())
        for ruta in engines.scan_command("semgrep"):
            self.assertFalse(ruta.startswith("/reglas/"), ruta)

    def test_contrato_de_semgrep_no_cambia(self):
        comando = engines.scan_command("semgrep")
        self.assertEqual(comando[0], "semgrep")
        self.assertIn("--metrics", comando)
        self.assertEqual(comando[comando.index("--metrics") + 1], "off")
        self.assertEqual(engines.CONTRACTS["semgrep"]["output"], "semgrep.sarif")

    def test_reglas_de_flujos_solo_en_opengrep(self):
        flujos = ids("motores/opengrep/reglas-flujos.yml")
        self.assertTrue(flujos)
        self.assertFalse(flujos & ids("motores/semgrep/reglas.yml"))
        self.assertFalse(flujos & ids("motores/semgrep/reglas-ruidosas.yml"))

    def test_workflow_de_semgrep_ya_no_baja_opengrep(self):
        texto = (RAIZ / ".github/workflows/omega-semgrep-imagen.yml").read_text()
        for prohibido in ("verify-blob", "OPENGREP_", "omegaPasadas\"]"):
            self.assertNotIn(prohibido, texto)

    def test_prepare_escribe_las_reglas_de_omega_en_el_volumen(self):
        import tempfile, zipfile
        from unittest import mock
        from omega import transfer

        def download(path, dest):
            with zipfile.ZipFile(dest, "w") as z:
                z.writestr("a.py", "x")

        with tempfile.TemporaryDirectory() as base:
            work = Path(base)
            with mock.patch.object(transfer, "WORK", work), mock.patch.object(transfer, "download", download):
                transfer.prepare("ev-" + "a" * 20, "semgrep")
            for destino, origen in (("reglas_omega.yml", "reglas.yml"), ("reglas_ruidosas.yml", "reglas-ruidosas.yml")):
                self.assertEqual((work / "out" / destino).read_bytes(), (RAIZ / "motores/semgrep" / origen).read_bytes())
            # El comando del contrato lee solo lo que el Job dejó en /salida.
            self.assertTrue((work / "out" / "reglas_omega.yml").is_file())


if __name__ == "__main__":
    unittest.main()
