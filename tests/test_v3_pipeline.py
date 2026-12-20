import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega import auth, catalog, data
from omega.web import pipeline, variants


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
        empty = b'{"version":"2.1.0","runs":[{"results":[],"properties":{"omegaPasadas":{"semgrep":"ok","opengrep":"ok"}}}]}'
        data.store_result(eid, "semgrep", empty)
        data.set_state(eid, "succeeded")
        self.assertEqual(pipeline.result(eid)["status"], "running")
        data.set_state(child, "failed")
        self.assertEqual(pipeline.result(eid)["status"], "not_approved")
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

    def test_dast_experimental_no_aprueba_por_ausencia_de_hallazgos(self):
        from omega import validaciones_dinamicas as vd
        eid = variants.launch({"input_id":"demo","selection":{"dast":True}})
        data.store_result(eid, "semgrep", b'{"version":"2.1.0","runs":[{"results":[],"properties":{"omegaPasadas":{"semgrep":"ok","opengrep":"ok"}}}]}')
        data.set_state(eid, "succeeded")
        for estado in (None, "no_probado", "error_tecnico", "no_aplicable", "inconcluso", "descartado", "validado"):
            filas = [{"hallazgo":"H","estado":estado,"motivo":"sintético"}] if estado else []
            raw = json.dumps({"version":1,"resultados":filas}).encode()
            sha = data.store_result(eid,"dast",raw)
            self.assertEqual(vd.listar(eid)["historial"][0]["sha256"], sha)
            doc = pipeline.reporting.analyze(eid, enrich=False)
            self.assertEqual(doc["status"], "parcial")
            gate = pipeline.result(eid)
            self.assertEqual(gate["status"], "not_approved" if estado == "validado" else "incomplete")
            self.assertNotEqual(gate["controls"][0]["status"], "clear")
        vd.guardar(eid, {"resultados":[]}, actor="usuario")
        self.assertEqual(pipeline.result(eid)["controls"][0]["findings"], 1)
        with self.assertRaises(ValueError):
            data.store_result(eid, "dast", b'{"version":1,"resultados":[{}]}')
        self.assertEqual(data.artifact_bytes(eid, "dast"), raw)

    def test_dast_solo_informativo_o_sin_artefacto(self):
        for blocking in [True, False]:
            eid = variants.launch({"input_id":"demo","selection":{"dast":blocking}})
            data.store_result(eid, "semgrep", b'{"version":"2.1.0","runs":[{"results":[],"properties":{"omegaPasadas":{"semgrep":"ok","opengrep":"ok"}}}]}')
            data.set_state(eid, "succeeded")
            self.assertEqual(pipeline.result(eid)["status"], "not_approved" if blocking else "incomplete")
            data.store_result(eid, "dast", b'{"version":1,"resultados":[]}')
            self.assertEqual(pipeline.result(eid)["status"], "incomplete")

    def test_dast_informativo_no_invalida_otro_control(self):
        eid = variants.launch({"input_id":"demo","selection":{"sast":True,"dast":False}})
        data.store_result(eid, "semgrep", b'{"version":"2.1.0","runs":[{"results":[],"properties":{"omegaPasadas":{"semgrep":"ok","opengrep":"ok"}}}]}')
        data.store_result(eid, "dast", b'{"version":1,"resultados":[]}')
        data.set_state(eid, "succeeded")
        self.assertEqual(pipeline.result(eid)["status"], "approved")

    def test_produccion_no_ofrece_la_imagen_experimental(self):
        from omega import config, engines
        with patch.object(config, "PROFILE", "production"):
            self.assertNotIn("dast", engines.enabled_names())
            self.assertNotIn("dast", engines.release_manifest()["engines"])
            self.assertFalse(any(v["motor"] == "dast" for v in variants.listing()["variants"]))
            with self.assertRaises(ValueError):
                variants.save_variant({"template":"dast","name":"Otra"}, "demo")
            with self.assertRaises(ValueError):
                variants.launch({"input_id":"demo","selection":{"dast":True}})
