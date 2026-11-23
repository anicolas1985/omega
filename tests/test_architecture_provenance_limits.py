"""Regresiones de procedencia para la reconciliación de arquitectura (#68)."""
import unittest
from unittest.mock import patch
from omega_v2 import architecture

EID = "ev-" + "a" * 20
REPO = "repo-test"


class ArchitectureEvidenceTests(unittest.TestCase):
    def test_current_evaluation_survives_twenty_findings(self):
        findings = ["0" * 23 + format(i, "x") for i in range(20)]
        evidence = architecture._bounded_evidence(findings + [EID], EID)
        self.assertEqual(len(evidence), 20)
        self.assertIn(EID, evidence)

    def test_discovery_does_not_drop_nodes_after_sixty(self):
        findings = [
            {"capability": "IaC", "path": f"module/{i}.tf",
             "resource": f"aws_s3_bucket.bucket_{i}", "message": "configuration",
             "rule": "TEST", "id": format(i, "024x")}
            for i in range(65)
        ]
        with patch("omega_v2.reporting.analyze", return_value={"findings": findings}), \\
             patch.object(architecture.data, "artifact_bytes", side_effect=OSError("no sbom")):
            nodes = architecture.discover(EID)
        self.assertEqual(len(nodes), 65)
        self.assertTrue(all(EID in n["evidence"] for n in nodes))


if __name__ == "__main__":
    unittest.main()
