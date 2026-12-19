"""Regresiones unitarias del Worker para #66; no sustituyen pruebas en el entorno de despliegue."""
import unittest
from unittest.mock import patch

from omega import worker


EVALUATION = {"id": "ev-" + "a" * 20}


class FakeKube:
    def __init__(self, result="succeeded", fail_create=False, fail_delete=False):
        self.result = result
        self.fail_create = fail_create
        self.fail_delete = fail_delete
        self.created = []
        self.deleted = []
        self.waited = []

    def create(self, collection, spec):
        if self.fail_create and collection == worker.API:
            raise RuntimeError("API unavailable")
        self.created.append((collection, spec))
        return spec

    def wait_job(self, name, **kwargs):
        return self.result

    def exit_code(self, name):
        return 1 if self.result == "failed" else 0

    def job_diagnostic(self, name):
        return "synthetic failure"

    def log_tail(self, name):
        return "synthetic log"

    def delete(self, collection, name):
        self.deleted.append((collection, name))
        if self.fail_delete and collection == worker.API:
            raise RuntimeError("synthetic deletion failure")

    def wait_deleted(self, name, timeout):
        self.waited.append(name)


class WorkerFailureTests(unittest.TestCase):
    def run_case(self, kube):
        with patch.object(worker.data, "state", return_value="running"), \
             patch.object(worker.data, "start_task") as start, \
             patch.object(worker.data, "heartbeat"), \
             patch.object(worker.data, "set_exit_code") as exit_code, \
             patch.object(worker.data, "finish_task") as finish, \
             patch.object(worker.data, "record_log") as log, \
             patch.object(worker.data, "record_execution"), \
             patch.object(worker, "volume_spec", return_value={"metadata": {"name": "synthetic"}}), \
             patch.dict(worker.MOTOR_IMAGES, {"semgrep": "synthetic-image"}):
            self.log = log
            result = worker.process_engine(kube, EVALUATION, "semgrep")
            return result, start.call_args_list, exit_code.call_args_list, finish.call_args_list

    def test_timeout_preserva_diagnostico_antes_de_borrar(self):
        class Timeout(FakeKube):
            def wait_job(self, name, **kwargs):
                kwargs['before_timeout_delete']()
                self.delete(worker.API, name)
                return 'timed_out'

            def job_diagnostic(self, name):
                return 'no_pod_status' if self.deleted else 'scan:waiting:ImagePullBackOff'

        resultado, _, _, etapas = self.run_case(Timeout())
        self.assertEqual(resultado, "timed_out")
        self.assertIn("ImagePullBackOff", etapas[0].args[4])
        self.assertEqual(self.log.call_args.args[-1], "synthetic log")

    def test_metricas_pod_y_diagnostico_acotado(self):
        from omega.kube import Kubernetes
        kube = object.__new__(Kubernetes)
        pod = {"metadata": {"creationTimestamp": "2026-01-01T12:00:00Z"}, "status": {
            "conditions": [{"type": "PodScheduled", "status": "True",
                            "lastTransitionTime": "2026-01-01T12:00:03Z"}],
            "containerStatuses": [{"name": "scan", "state": {"terminated": {
                "startedAt": "2026-01-01T12:00:08Z", "finishedAt": "2026-01-01T12:00:21Z",
                "reason": "Error", "exitCode": 2}}}]}}
        kube.get = lambda *_: {}
        kube.list = lambda *_: [pod]
        self.assertEqual(kube.pod_result('job'), (2, {"scheduling": 3, "startup": 5, "running": 13}))
        pod["status"] = {"conditions": [{"type": "PodScheduled", "status": "False",
                                         "reason": "Unschedulable", "message": "privado"}]}
        detail = kube.job_diagnostic("job")
        self.assertIn("Unschedulable", detail)
        self.assertNotIn("privado", detail)
        self.assertIn("scheduling", kube.pod_result("job")[1])

    def test_smoke_muestra_tiempos_sin_exponer_el_mensaje(self):
        import io
        import os
        import runpy
        import sys
        from pathlib import Path
        from contextlib import redirect_stdout
        script = Path(__file__).resolve().parents[1] / "ops/omega/smoke-diagnostics.py"
        payload = '{"tasks":[{"motor":"grype","stage":"scan","state":"timed_out",' \
                  '"detail":"ImagePullBackOff privado","execution_details":' \
                  '{"pod_seconds":{"startup":10,"privado":5},"log":"privado"}}]}'
        with patch.dict(os.environ, {}, clear=True), patch.object(sys, "argv", ["smoke", "2", "15"]), \
                patch.object(sys, "stdin", io.StringIO(payload)), redirect_stdout(io.StringIO()) as out:
            runpy.run_path(str(script), run_name="__main__")
        self.assertIn("startup=10s [ImagePullBackOff]", out.getvalue())
        self.assertNotIn("privado", out.getvalue())

    def test_timeout_stops_pipeline_and_cleans_workspace(self):
        kube = FakeKube(result="timeout")
        result, started, codes, finished = self.run_case(kube)
        self.assertEqual(result, "timeout")
        self.assertEqual(len([c for c in kube.created if c[0] == worker.API]), 1)
        self.assertEqual(len([c for c in kube.deleted if c[0] == worker.API]), 1)
        self.assertTrue(any(c.args[3] == "timeout" for c in finished))
        self.assertEqual(codes[0].args[3], None)
        self.assertEqual(finished[-1].args[3], "succeeded")

    def test_api_failure_records_terminal_stage_and_cleans_pvc(self):
        kube = FakeKube(fail_create=True)
        result, started, codes, finished = self.run_case(kube)
        self.assertEqual(result, "failed")
        self.assertFalse(any(c[0] == worker.API for c in kube.deleted))
        self.assertTrue(any(c[0] == worker.PVC for c in kube.deleted))
        self.assertTrue(any(c.args[3] == "failed" for c in finished))

    def test_unconfirmed_job_deletion_preserves_workspace(self):
        kube = FakeKube(result="failed", fail_delete=True)
        result, started, codes, finished = self.run_case(kube)
        self.assertEqual(result, "cleanup_failed")
        self.assertFalse(any(c[0] == worker.PVC for c in kube.deleted))
        self.assertEqual(finished[-1].args[3], "cleanup_failed")


if __name__ == "__main__":
    unittest.main()
