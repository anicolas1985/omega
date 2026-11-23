"""Reconciliación de arquitectura: detecta desde evidencia y nunca pisa lo editado por SAE (#9)."""
import json
import tempfile
import unittest
from pathlib import Path

from omega_v2 import architecture, auth, catalog, data


def fs_result(dockerfile=True):
    results = [{"Target": "infra/main.tf", "Misconfigurations": [
        {"AVDID": "AVD-AWS-0086", "Title": "S3 público", "Message": "aws_s3_bucket.comprobantes acl", "Severity": "HIGH",
         "Status": "FAIL", "CauseMetadata": {"StartLine": 3, "Resource": "aws_s3_bucket.comprobantes"}},
        {"AVDID": "AVD-AWS-0107", "Title": "security_group abierto", "Message": "aws_security_group.pagos 22",
         "Severity": "CRITICAL", "Status": "FAIL", "CauseMetadata": {"StartLine": 11, "Resource": "aws_security_group.pagos"}}]},
        {"Target": "app/config.py", "Secrets": [{"RuleID": "aws-access-key-id", "Severity": "CRITICAL", "Title": "AWS", "StartLine": 2}]}]
    if dockerfile:
        results.append({"Target": "Dockerfile", "Misconfigurations": [
            {"AVDID": "AVD-DS-0002", "Title": "root", "Message": "Sin USER", "Severity": "HIGH", "Status": "FAIL"}]})
    return json.dumps({"SchemaVersion": 2, "Results": results}).encode()


class ArquitecturaTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.saved = (data.ROOT, auth.BOOTSTRAP_FILE)
        data.ROOT = Path(self.temp.name) / "datos"
        auth.BOOTSTRAP_FILE = Path(self.temp.name) / "x"
        data.initialize(); auth.initialize()
        inst = catalog.add("institution", "Inst"); prod = catalog.add("product", "Prod", inst["id"])
        comp = catalog.add("component", "Comp", prod["id"])
        self.repo = catalog.add("repository", "repo", comp["id"])["id"]

    def tearDown(self):
        data.ROOT, auth.BOOTSTRAP_FILE = self.saved
        self.temp.cleanup()

    def evaluation(self, dockerfile=True):
        eid = data.create("demo", "normal", repository_id=self.repo)
        data.store_result(eid, "trivy-fs", fs_result(dockerfile))
        data.set_state(eid, "succeeded", "")
        return eid

    def test_reconciliacion_respeta_sae(self):
        # Un nodo manual de SAE previo.
        manual = {"id": "n-" + "a" * 16, "name": "Usuarios finales", "kind": "external", "x": 60, "y": 500}
        architecture.save(self.repo, 0, {"nodes": [manual], "edges": []})
        first = self.evaluation()
        r1 = architecture.reconcile(self.repo, first, "ana.lista")
        self.assertGreaterEqual(r1["agregados"], 4)
        doc = architecture.get(self.repo)
        kinds = {n["kind"] for n in doc["nodes"] if n["origin"] == "motor"}
        self.assertTrue({"database", "network", "identity", "service"} <= kinds, kinds)
        self.assertTrue(all(n["estado"] == "detectado" and first in n["evidence"] for n in doc["nodes"] if n["origin"] == "motor"))
        # SAE renombra, mueve y valida un nodo detectado (revisor).
        nodes = doc["nodes"]
        target = next(n for n in nodes if n["kind"] == "database")
        target.update(name="Bucket de comprobantes", x=900, y=40, estado="validado")
        architecture.save(self.repo, doc["revision"], {"nodes": nodes, "edges": []}, can_validate=True)
        # Segunda evaluación sin Dockerfile.
        second = self.evaluation(dockerfile=False)
        r2 = architecture.reconcile(self.repo, second, "ana.lista")
        self.assertEqual(r2["agregados"], 0)
        self.assertEqual(r2["no_redetectados"], 1)
        doc = architecture.get(self.repo)
        kept = next(n for n in doc["nodes"] if n["id"] == target["id"])
        self.assertEqual((kept["name"], kept["x"], kept["estado"]), ("Bucket de comprobantes", 900, "validado"))
        self.assertIn(second, kept["evidence"])
        docker = next(n for n in doc["nodes"] if n["name"] == "Contenedor de la aplicación")
        self.assertFalse(docker["vigente"])  # no se borra: queda marcado
        self.assertTrue(any(n["id"] == manual["id"] and n["origin"] == "sae" for n in doc["nodes"]))
        self.assertIn("arquitectura.reconciliacion", [e["action"] for e in auth.audit_events()])

    def test_reconciliar_solo_evaluaciones_del_repositorio(self):
        otra = data.create("demo", "normal")
        data.set_state(otra, "succeeded", "")
        with self.assertRaises(ValueError):
            architecture.reconcile(self.repo, otra, "ana.lista")

    def test_evidencia_debe_existir(self):
        node = {"id": "n-" + "c" * 16, "name": "API", "kind": "api", "x": 10, "y": 10, "evidence": ["ev-" + "f" * 20]}
        with self.assertRaises(ValueError):
            architecture.save(self.repo, 0, {"nodes": [node], "edges": []})


if __name__ == "__main__":
    unittest.main()
