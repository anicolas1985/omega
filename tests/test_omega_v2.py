"""Pruebas mínimas del contrato de almacenamiento y Jobs del clean break."""
from __future__ import annotations

import io
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from omega_v2 import data
from omega_v2.kube import job_spec, volume_name


def make_zip(name: str, contents: bytes) -> bytes:
    mem = io.BytesIO()
    with zipfile.ZipFile(mem, "w") as z:
        z.writestr(name, contents)
    return mem.getvalue()


class DataTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def test_upload_priority_and_cancel(self):
        src = data.store_input(make_zip("a.py", b"print('ok')"))
        eid = data.create(src, "critica")
        self.assertTrue(data.get(eid))
        self.assertEqual(data.claim()["id"], eid)
        self.assertTrue(data.cancel(eid))
        self.assertEqual(data.state(eid), "cancelling")
        data.set_state(eid, "cancelled")
        self.assertEqual(data.state(eid), "cancelled")

    def test_reject_zip_traversal(self):
        for path in ("../secret", "/etc/passwd", "a/../../secret", "C:/secret"):
            with self.assertRaises(ValueError):
                data.validate_zip(make_zip(path, b"x"))

    def test_claim_priority_fifo(self):
        first = data.create("demo", "normal")
        second = data.create("demo", "critica")
        self.assertEqual(data.claim()["id"], second)
        self.assertEqual(data.claim()["id"], first)

    def test_dashboard_reports_observed_execution_only(self):
        eid = data.create("demo", "normal")
        overview = data.dashboard()
        self.assertEqual(overview["total"], 1)
        self.assertEqual(overview["active"], 1)
        self.assertEqual(overview["engine_count"], 2)
        self.assertEqual(overview["complete_two_engines"], 0)
        self.assertIsNone(data.insights("ev-" + "0" * 20))
        self.assertEqual(data.insights(eid)["not_evaluated"],
                         ["cdxgen", "semgrep"])

    def test_insights_read_actual_sarif_and_sbom(self):
        import json
        eid = data.create("demo", "alta")
        data.store_result(eid, "cdxgen", json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [{"name": "example-lib", "version": "1.2", "type": "library"}]
        }).encode())
        data.store_result(eid, "semgrep", json.dumps({
            "version": "2.1.0", "runs": [{"results": [
                {"ruleId": "test.rule", "level": "warning",
                 "message": {"text": "example"},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "src/example.py"},
                     "region": {"startLine": 7}}}]}]}]
        }).encode())
        details = data.insights(eid)
        self.assertEqual(details["sbom"]["count"], 1)
        self.assertEqual(details["semgrep"]["count"], 1)
        self.assertEqual(details["semgrep"]["findings"][0]["path"], "src/example.py")
        self.assertEqual(details["not_evaluated"], [])

    def test_identity_is_not_leaked(self):
        eid = data.create("demo", "baja")
        self.assertNotIn("token", data.get(eid))
        self.assertFalse(data.authenticated(eid, "incorrecto"))


class JobTest(unittest.TestCase):
    def test_scanner_has_no_secret_or_token_or_network_exception(self):
        eid = "ev-" + "a" * 20
        image = "ghcr.io/anicolas1985/omega-v2-semgrep@sha256:" + "1" * 64
        backend = "ghcr.io/anicolas1985/omega-v2-backend@sha256:" + "2" * 64
        spec = job_spec(eid, "semgrep", "scan", image, backend)
        pod = spec["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertNotIn("credential", [v["name"] for v in pod["volumes"]])
        self.assertEqual(spec["spec"]["template"]["metadata"]["labels"]["omega-role"], "scanner")
        self.assertTrue(pod["containers"][0]["volumeMounts"][0]["readOnly"])

    def test_unique_pvc_by_engine(self):
        eid = "ev-" + "b" * 20
        self.assertNotEqual(volume_name(eid, "semgrep"), volume_name(eid, "cdxgen"))


if __name__ == "__main__":
    unittest.main()
