import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega_v2 import auth, catalog, data
from omega_v2.v3 import pipeline, variants


class Pipeline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = patch.object(data, "ROOT", Path(tmp.name))
        root.start()
        self.addCleanup(root.stop)
        data.initialize()
        auth.initialize()
        pipeline.initialize()

    def test_group_requires_evidence_for_each_blocking_variant(self):
        variant = variants.save_variant(
            {"template":"sast","name":"Variante aislada","parameter":"1","blocking":True}, "andy")
        eid = variants.launch({"input_id":"demo","selection":{"sast":True,variant:None}})
        with data.connect() as con:
            child = con.execute("SELECT eid FROM scan_members WHERE root=? AND eid<>?", (eid,eid)).fetchone()[0]
        empty = b'{"version":"2.1.0","runs":[]}'
        data.store_result(eid, "semgrep", empty)
        data.set_state(eid, "succeeded")
        self.assertEqual(pipeline.result(eid)["status"], "running")
        data.set_state(child, "failed")
        self.assertEqual(pipeline.result(eid)["status"], "incomplete")
        eid = variants.launch({"input_id":"demo","selection":{"sast":True,variant:None}})
        with data.connect() as con:
            child = con.execute("SELECT eid FROM scan_members WHERE root=? AND eid<>?", (eid,eid)).fetchone()[0]
        for member in (eid,child):
            data.store_result(member, "semgrep", empty)
            data.set_state(member, "succeeded")
        self.assertEqual(pipeline.result(child)["status"], "approved")
        findings = {"version":"2.1.0","runs":[{"results":[{"ruleId":"regla-de-prueba",
                    "message":{"text":"Hallazgo sintético"},"locations":[{"physicalLocation":{
                        "artifactLocation":{"uri":"demo.py"},"region":{"startLine":1}}}]}]}]}
        data.store_result(child, "semgrep", json.dumps(findings).encode())
        result = pipeline.result(eid)
        self.assertEqual(result["status"], "not_approved")
        self.assertEqual(result["blocking_failures"][0]["variant"], "Variante aislada")

    def test_token_rotates_and_revokes(self):
        inst=catalog.add("institution","Demo")["id"]
        product=catalog.add("product","Producto",inst)["id"]
        comp=catalog.add("component","API",product)["id"]
        repo=catalog.add("repository","api-demo",comp)["id"]
        first = pipeline.update_token(repo, "rotate", "andy")["token"]
        self.assertEqual(pipeline.token_scope("Bearer "+first), repo)
        second = pipeline.update_token(repo, "rotate", "andy")["token"]
        self.assertIsNone(pipeline.token_scope("Bearer "+first))
        self.assertEqual(pipeline.token_scope("Bearer "+second), repo)
        pipeline.update_token(repo, "revoke", "andy")
        self.assertIsNone(pipeline.token_scope("Bearer "+second))
