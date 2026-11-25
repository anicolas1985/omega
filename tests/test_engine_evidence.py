import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from omega_v2 import data, reporting
from omega_v2.v3.findings_search import correlated


class EngineEvidenceTests(unittest.TestCase):
    def test_concurrent_retry_preserves_selection(self):
        with tempfile.TemporaryDirectory() as root, patch.object(data, "ROOT", Path(root)):
            data.initialize()
            parent = data.create("demo", "normal", checks=["checkov-dockerfile", "checkov-secrets", "sast"])
            with data.connect() as con:
                con.execute("UPDATE evaluations SET state='partial' WHERE id=?", (parent,))
            ev = data.get(parent)
            ev["artifacts"] = [{"motor": "semgrep"}]
            with ThreadPoolExecutor(4) as pool:
                children = list(pool.map(lambda _: data.retry_missing(ev), range(4)))
            self.assertEqual(len(set(children)), 1)
            child = data.get(children[0])
            self.assertEqual(child["checks"], ["checkov-dockerfile", "checkov-secrets"])
            self.assertEqual(child["motors"], ["checkov"])
            self.assertEqual(reporting.tool_versions(child)[0]["image"], "Sin digest registrado")
            child["tasks"] = [{"stage": "scan", "motor": "checkov", "execution_details": {"image": "historica"}, "state": "succeeded"}]
            self.assertEqual(reporting.tool_versions(child)[0]["image"], "historica")

    def test_grouping_preserves_distinct_locations(self):
        finding = dict(id="one", engine="trivy", severity="alta", rule="example", capability="SCA",
                       cve="CVE-2020-1234", package="pkg", installed="1", path="lock")
        groups = list(correlated([finding, dict(finding, id="two", engine="grype"),
                                  dict(finding, id="three", path="another-lock")]))
        self.assertEqual(len(groups), 2)
        self.assertEqual([s["id"] for s in groups[0]["sources"]], ["one", "two"])

    def test_evidencia_checkov_por_marco(self):
        import json
        from omega_v2.transfer import checkov_artifact
        self.addCleanup(setattr, data, "ROOT", data.ROOT)
        with tempfile.TemporaryDirectory() as root:
            data.ROOT = Path(root)
            data.initialize()
            eid = data.create("demo", "normal", checks=["checkov-secrets","checkov-dockerfile"])
            payload = {"check_type":"secrets","results":{"failed_checks":[{
                "check_id":"example","check_name":"Ejemplo","file_path":"/config",
                "file_line_range":[1,1],"severity":"HIGH"}]}}
            data.store_result(eid, "checkov", json.dumps(checkov_artifact(payload)).encode())
            data.set_state(eid, "succeeded", "Fixture")
            report = reporting.analyze(eid, enrich=False)
            self.assertEqual(report["status"], "parcial")
            self.assertEqual(report["coverage"]["Secretos"]["estado"], "cubierta")
            self.assertEqual(report["findings"][0]["capability"], "Secretos")
