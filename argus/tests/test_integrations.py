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


    def test_akamai_requires_matching_asset_and_observes_active_version(self):
        host = "example.luna.akamaiapis.net"
        asset = dict(host=host, kind="akamai", profile="25")
        iid = adapters.configure(self.con, asset)
        app.inventory.save(self.con, {"assets": [asset]}, app.now())
        for version, expected in ((12, "ok"), (None, "deviation")):
            record = dict(host=host, id=25, productionVersion=version)
            adapters.ingest(self.con, iid, json.dumps(record).encode(), app.now(), collected=True)
            self.assertEqual(self.con.execute("SELECT status FROM controls ORDER BY id DESC").fetchone()[0], expected)
        with self.assertRaises(ValueError):
            adapters.ingest(self.con, iid, json.dumps(dict(record, id=26)).encode(), app.now())

    def test_inventory_and_key_rotation(self):
        asset = {"host": "local.test", "kind": "podman"}
        iid = adapters.configure(self.con, asset)
        app.inventory.save(self.con, {"assets": [asset]}, app.now())
        def status():
            return app.inventory.compare(self.con)["items"][0]["status"]
        first = adapters.rotate_key(self.con, iid)
        second = adapters.rotate_key(self.con, iid)
        self.assertFalse(adapters.check_key(self.con, iid, "Bearer " + first))
        self.assertTrue(adapters.check_key(self.con, iid, "Bearer " + second))
        self.assertEqual(status(), "sin_evidencia")
        for when, expected in ((app.now(), "observado"), ("2000-01-01T00:00:00+00:00", "evidencia_vencida")):
            self.con.execute("UPDATE collector_keys SET last_seen=? WHERE integration=?", (when, iid))
            self.assertEqual(status(), expected)
        app.inventory.save(self.con, {"assets": []}, app.now())
        self.assertEqual(status(), "fuera_de_inventario")

    def test_runtime_comparison_requires_both_sources(self):
        commit = "a" * 40
        contract = dict(schema="omega.runtime.v1", evaluation="ev-" + "a"*20, commit=commit,
                        repository="https://github.com/example/app", state="succeeded", artifacts=["semgrep"])
        observed = dict(namespace="test", environment="qa", workload="pod", container="app",
                        pod_uid="uid", image_digest="sha256:" + "b"*64, revision=commit,
                        repository=contract["repository"])
        self.con.execute("""INSERT INTO executions
            (id,tool,scope,state,token,requested_by,created,evidence_sha256) VALUES(?,?,?,?,?,?,?,?)""",
            ("run","k8s",'["test"]',"succeeded","","operator",app.now(),"c"*64))
        payload = dict(contract=contract, runtime=observed, execution="run")
        def result():
            return app.runtime_trace.reconcile(self.con, payload, app.now())
        first = result()
        self.assertEqual(first["status"], "coincide")
        self.assertEqual(result()["sha256"], first["sha256"])
        observed["revision"] = "d"*40
        self.assertEqual(result()["status"], "desviación")
        contract["commit"] = None
        self.assertEqual(result()["status"], "sin_evidencia")
        observed["namespace"] = "other"
        with self.assertRaises(ValueError):
            result()
