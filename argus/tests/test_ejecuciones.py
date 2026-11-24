import json, os, sys, tempfile, unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app, collector, executor

NS_OK = {"metadata": {"labels": {"pod-security.kubernetes.io/enforce": "restricted"}}}
DENY = [{"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}]
GOOD_POD = {"metadata": {"name": "core"}, "status": {"phase": "Running"},
            "spec": {"automountServiceAccountToken": False, "securityContext": {"runAsNonRoot": True},
                     "containers": [{"name": "c", "image": "ghcr.io/x@sha256:" + "a" * 64,
                                     "securityContext": {"readOnlyRootFilesystem": True,
                                                         "allowPrivilegeEscalation": False,
                                                         "capabilities": {"drop": ["ALL"]}}}]}}


class Ejecuciones(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.db, self.ev = app.DB, app.EVIDENCE
        app.DB = Path(self.t.name) / "a.sqlite"; app.EVIDENCE = Path(self.t.name) / "ev"

    def tearDown(self):
        app.DB, app.EVIDENCE = self.db, self.ev; self.t.cleanup()

    def test_recurrencia_conserva_parametros_y_revalida_el_activo(self):
        from datetime import datetime, timedelta, timezone
        asset = app.add_asset("argus-system","admin")
        future = (datetime.now(timezone.utc)+timedelta(days=1)).isoformat()
        with app.database() as con:
            con.execute("INSERT INTO function_settings VALUES ('k8s-control-health',120,1)")
        first = app.create_execution("k8s-control-health",[asset["id"]],"admin",future,"weekly")
        self.assertIsNone(app.claim_execution())
        with app.database() as con:
            con.execute("UPDATE execution_settings SET due='2000-01-01'")
            con.execute("UPDATE function_settings SET timeout=300,unbuffered=0")
        claimed = app.claim_execution()
        self.assertEqual((claimed["id"],claimed["timeout"],claimed["unbuffered"]),(first["id"],120,True))
        self.assertIsNone(app.claim_execution())
        with app.database() as con:
            following = con.execute("SELECT id FROM executions WHERE state='scheduled'").fetchone()[0]
            self.assertEqual(con.execute("SELECT timeout FROM execution_settings WHERE id=?",(following,)).fetchone()[0],120)
            con.execute("UPDATE execution_settings SET due='2000-01-01' WHERE id=?",(following,))
        app.set_asset_authorization(asset["id"],False,"admin")
        self.assertIsNone(app.claim_execution())
        self.assertEqual(app.execution(following)["state"],"failed")
        with app.database() as con:
            self.assertEqual(con.execute("SELECT count(*) FROM executions").fetchone()[0],2)

    def test_namespace_conforme_y_desviado(self):
        ok = collector.evaluate_namespace("a", NS_OK, DENY, [{}], [GOOD_POD])
        self.assertTrue(all(o["status"] == "ok" for o in ok), [o for o in ok if o["status"] != "ok"])
        bad_pod = json.loads(json.dumps(GOOD_POD)); bad_pod["spec"]["containers"][0]["image"] = "x:latest"
        bad_pod["spec"]["hostNetwork"] = True
        bad = {o["control_id"]: o for o in collector.evaluate_namespace("b", {"metadata": {}}, [], [], [bad_pod])}
        for cid in ("ns-psa-restricted", "ns-networkpolicy-default-deny", "image-pinned-digest", "pod-no-host-access"):
            self.assertEqual(bad[cid]["status"], "deviation", cid)

    def _run(self, observations_status="ok"):
        asset = app.add_asset("argus-system", "admin")
        ex = app.create_execution("k8s-control-health", [asset["id"]], "admin")
        claimed = app.claim_execution()
        obs = collector.evaluate_namespace("argus-system", NS_OK, DENY, [{}], [GOOD_POD])
        if observations_status == "deviation":
            obs = collector.evaluate_namespace("argus-system", {"metadata": {}}, DENY, [{}], [GOOD_POD])
        payload = json.dumps({"execution": ex["id"], "tool": "k8s-control-health", "scope": ["argus-system"],
                              "observations": obs, "errors": []}).encode()
        return ex, claimed, payload

    def test_ciclo_completo_token_unico_y_comparacion(self):
        ex, claimed, payload = self._run()
        with self.assertRaises(PermissionError):
            app.ingest_result(ex["id"], "otro", payload)
        self.assertEqual(app.ingest_result(ex["id"], claimed["token"], payload), "succeeded")
        with self.assertRaises(PermissionError):  # credencial de un solo uso
            app.ingest_result(ex["id"], claimed["token"], payload)
        detail = app.execution(ex["id"], True)
        self.assertEqual(len(detail["observations"]), 10)
        self.assertNotIn("token", detail)
        ex2, claimed2, payload2 = self._run("deviation")
        app.ingest_result(ex2["id"], claimed2["token"], payload2)
        changes = app.execution(ex2["id"], True)["changes"]
        self.assertEqual(changes[0]["control_id"], "ns-psa-restricted")
        self.assertEqual((changes[0]["before"], changes[0]["after"]), ("ok", "deviation"))

    def test_entregas_concurrentes_consumen_una_sola_credencial(self):
        ex, claimed, payload = self._run()
        ready = Barrier(2)
        original_loads = json.loads

        def synchronize_payload(raw, *args, **kwargs):
            if raw is payload:
                ready.wait(timeout=5)
            return original_loads(raw, *args, **kwargs)

        def deliver():
            try:
                return app.ingest_result(ex["id"], claimed["token"], payload)
            except PermissionError:
                return "denied"

        with patch.object(json, "loads", synchronize_payload), ThreadPoolExecutor(2) as pool:
            futures = [pool.submit(deliver) for _ in range(2)]
            self.assertCountEqual([f.result() for f in futures], ["succeeded", "denied"])
        self.assertEqual(len(app.execution(ex["id"], True)["observations"]), 10)
        self.assertEqual((app.EVIDENCE / (ex["id"] + ".json")).read_bytes(), payload)

    def test_alcance_y_activos_no_autorizados(self):
        ex, claimed, payload = self._run()
        bad = json.loads(payload); bad["observations"][0]["asset"] = "k8s:kube-system"
        with self.assertRaises(ValueError):
            app.ingest_result(ex["id"], claimed["token"], json.dumps(bad).encode())
        asset = app.add_asset("otro", "admin"); app.set_asset_authorization(asset["id"], False, "admin")
        with self.assertRaises(ValueError):
            app.create_execution("k8s-control-health", [asset["id"]], "admin")
        with self.assertRaises(ValueError):
            app.create_execution("kubescape", [asset["id"]], "admin")
        with self.assertRaises(ValueError):
            app.add_asset("../etc", "admin")

    def test_job_del_colector_acotado(self):
        spec = executor.job_spec("exe-" + "a" * 20, "k8s-control-health", ["argus-system"],
                                 "ghcr.io/anicolas1985/argus@sha256:" + "b" * 64)
        pod = spec["spec"]["template"]["spec"]
        c = pod["containers"][0]
        self.assertEqual(pod["serviceAccountName"], "argus-collector")
        self.assertEqual(c["command"], ["python3", "/app/collector.py", "exe-" + "a" * 20])
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(spec["metadata"]["namespace"], "argus-exec")
        # El usuario del colector debe poder leer el Secret montado con modo 0440.
        self.assertEqual(pod["securityContext"]["fsGroup"], pod["securityContext"]["runAsUser"])
        cred = [v for v in pod["volumes"] if v["name"] == "credential"][0]
        self.assertEqual(cred["secret"]["defaultMode"], 0o440)


if __name__ == "__main__":
    unittest.main()
