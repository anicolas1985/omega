import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import app
import integrations as adapters


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        original = app.DB
        self.addCleanup(setattr,app,"DB",original)
        app.DB = Path(tmp.name) / "tests.db"
        self.con = app.database()
        self.addCleanup(self.con.close)

    def test_podman(self):
        iid = adapters.configure(self.con, {"kind":"podman","host":"rhel.test"})
        raw = json.dumps({"host":{"hostname":"rhel.test","security":{"rootless":False,"seccompEnabled":True}}}).encode()
        self.assertEqual(adapters.ingest(self.con,iid,raw,app.now())["controls"],3)
        self.assertTrue(adapters.ingest(self.con,iid,raw,app.now())["duplicate"])
        self.assertEqual({r[0] for r in self.con.execute("SELECT status FROM controls")},{"ok","deviation","not_evaluated"})
        with self.assertRaises(ValueError):
            adapters.ingest(self.con,iid,raw.replace(b"rhel",b"other"),app.now())

    def test_xccdf(self):
        raw = b'<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2"><target>rhel.test</target><profile idref="cis"/><rule-result idref="rule_1"><result>fail</result></rule-result></TestResult>'
        self.assertEqual(list(adapters.openscap(raw,"rhel.test","cis")),[("rule_1","fail","deviation")])
        for invalid in (b"<!DOCTYPE x>"+raw, raw.replace(b"cis",b"other")):
            with self.assertRaises(ValueError):
                list(adapters.openscap(invalid,"rhel.test","cis"))

    def test_certificate(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=service.test","-keyout",os.path.join(tmp,"key")],check=True,capture_output=True)
            self.assertEqual(list(adapters.certificate(result.stdout,"service.test"))[0][2],"ok")
            with self.assertRaises(ValueError):
                list(adapters.certificate(result.stdout,"other.test"))
