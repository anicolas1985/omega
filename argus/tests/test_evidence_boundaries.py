"""Regression tests for offline host-evidence imports; no external targets contacted."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app
import integrations


class EvidenceBoundaryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        previous = app.DB
        app.DB = Path(temp.name) / "argus-test.sqlite"
        self.addCleanup(setattr, app, "DB", previous)
        self.con = app.database()
        self.addCleanup(self.con.close)

    def test_configuration_is_inert_until_report_import(self):
        for kind, profile in (("podman", ""), ("openscap", "cis_test"), ("tls", "")):
            integrations.configure(self.con, {"kind": kind, "host": "lab.test", "profile": profile})
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM controls").fetchone()[0], 0)
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM host_integrations WHERE imported_at IS NOT NULL").fetchone()[0], 0)

    def test_import_rejects_mismatched_host_without_writing_observations(self):
        iid = integrations.configure(self.con, {"kind": "podman", "host": "authorized.test"})
        report = json.dumps({"host": {"hostname": "other.test", "security": {
            "rootless": True, "seccompEnabled": True, "selinuxEnabled": True
        }}}).encode()
        with self.assertRaises(ValueError):
            integrations.ingest(self.con, iid, report, app.now())
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM controls").fetchone()[0], 0)
        self.assertIsNone(self.con.execute("SELECT digest FROM host_integrations WHERE id=?", (iid,)).fetchone()[0])

    def test_same_evidence_is_idempotent_and_hash_is_over_original_bytes(self):
        iid = integrations.configure(self.con, {"kind": "podman", "host": "lab.test"})
        raw = b'{"host":{"hostname":"lab.test","security":{"rootless":true,"seccompEnabled":true,"selinuxEnabled":false}}}'
        import hashlib
        receipt = integrations.ingest(self.con, iid, raw, app.now())
        self.assertEqual(receipt["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(receipt["controls"], 3)
        self.assertTrue(integrations.ingest(self.con, iid, raw, app.now())["duplicate"])
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM controls").fetchone()[0], 3)
        self.assertEqual(self.con.execute("SELECT DISTINCT evidence FROM controls").fetchone()[0], "sha256:" + receipt["sha256"])

    def test_xccdf_requires_matching_profile_and_target(self):
        iid = integrations.configure(self.con, {"kind": "openscap", "host": "lab.test", "profile": "cis_test"})
        raw = (b'<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2">'
               b'<target>lab.test</target><profile idref="wrong"/>'
               b'<rule-result idref="rule_1"><result>pass</result></rule-result></TestResult>')
        with self.assertRaises(ValueError):
            integrations.ingest(self.con, iid, raw, app.now())
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM controls").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
