import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app

class TestArgus(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_db = app.DB
        app.DB = Path(self.temp.name) / "argus.sqlite"
        self.old_admin = os.environ.get("ARGUS_API_TOKEN")
        self.old_viewer = os.environ.get("ARGUS_VIEW_TOKEN")
        os.environ["ARGUS_API_TOKEN"] = "only-local-test-admin-token-123456"
        os.environ["ARGUS_VIEW_TOKEN"] = "only-local-test-viewer-token-123456"

    def tearDown(self):
        app.DB = self.old_db
        for key, old in (("ARGUS_API_TOKEN", self.old_admin), ("ARGUS_VIEW_TOKEN", self.old_viewer)):
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old
        self.temp.cleanup()

    def test_catalog(self):
        self.assertEqual(len(app.CATALOG["cases"]), 5)
        self.assertEqual(app.CATALOG["cases"][0]["status"], "active")
        self.assertEqual({c["id"] for c in app.CATALOG["cases"] if c["status"] == "active"}, {"UC-01", "UC-03"})

    def test_separated_roles(self):
        self.assertEqual(app.check_token("Bearer only-local-test-admin-token-123456"), "admin")
        self.assertEqual(app.check_token("Bearer only-local-test-viewer-token-123456"), "viewer")
        self.assertIsNone(app.check_token("Bearer only-local-test-viewer-token-123456", ("admin",)))
        self.assertIsNone(app.check_token("Bearer wrong"))

    def test_observation_validation(self):
        data = {"asset": "host-1", "control": "agent", "expected": "reporting", "observed": "missing",
                "status": "deviation", "evidence": "test-only", "source": "manual"}
        record = app.record_observation(data)
        self.assertEqual(record[4], "deviation")
        data["evidence"] = ""
        with self.assertRaises(ValueError):
            app.record_observation(data)
        data["status"] = "unknown"
        with self.assertRaises(ValueError):
            app.record_observation(data)

    def test_database_is_private(self):
        with app.database() as db:
            db.execute("INSERT INTO controls(asset,control,expected,observed,status,evidence,source,observed_at) "
                       "VALUES (?,?,?,?,?,?,?,?)",
                       ("host-1", "agent", "active", "inactive", "deviation", "demo", "manual", app.now()))
        with app.database() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM controls").fetchone()[0], 1)

if __name__ == "__main__":
    unittest.main()
