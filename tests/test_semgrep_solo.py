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
    def test_dockerfile_sin_opengrep_ni_envoltorio(self):
        texto = (RAIZ / "motores/semgrep/Dockerfile").read_text()
        codigo = "\n".join(l for l in texto.lower().splitlines() if not l.lstrip().startswith("#"))
        for prohibido in ("opengrep", "omega_semgrep", "omega-flujos", "/opt/omega-bin"):
            self.assertNotIn(prohibido, codigo)
        self.assertIn('ENTRYPOINT ["semgrep"]', texto)
        self.assertIn("SEMGREP_SEND_METRICS=off", texto)
        self.assertIn("USER 10001:10001", texto)
        self.assertIsNotNone(re.search(r"^ARG SEMGREP_VERSION=1\.184\.0$", texto, re.M))
        self.assertFalse((RAIZ / "motores/semgrep/omega_semgrep.py").exists())
        self.assertFalse((RAIZ / "motores/semgrep/reglas-flujos.yml").exists())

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


if __name__ == "__main__":
    unittest.main()
