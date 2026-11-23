import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega_v2 import data, reporting


class IntegridadEvidencia(unittest.TestCase):
    def test_artefacto_modificado_no_acredita_cobertura(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(data, "ROOT", Path(directory)):
            data.initialize()
            eid = data.create("demo", "normal")
            data.store_result(eid, "semgrep", b'{"version":"2.1.0","runs":[]}')
            path = data.ROOT / "results" / eid / data.MOTORS["semgrep"]
            path.write_bytes(b'{"version":"2.1.0","runs":[{}]}')
            with self.assertRaisesRegex(ValueError, "huella"):
                data.artifact_bytes(eid, "semgrep")
            result = reporting.analyze(eid, enrich=False)
            self.assertEqual(result["coverage"]["SAST"]["estado"], "sin_evidencia")
            self.assertIn("semgrep", result["not_evaluated"])
            self.assertEqual(result["status"], "parcial")
