"""Cancelación, timeouts, errores de Kubernetes, limpieza y recuperación del Worker (#16)."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega import config, data, worker
from omega.kube import API, CORE_SERVICES, PVC, SECRET, Kubernetes


class FakeKube:
    def __init__(self, outcomes=None, fail_create=False, fail_delete=False, on_wait=None):
        self.outcomes = outcomes or {}
        self.fail_create, self.fail_delete, self.on_wait = fail_create, fail_delete, on_wait
        self.objects = {}
        self.deleted = []

    def create(self, collection, obj):
        if self.fail_create:
            raise RuntimeError("API de Kubernetes no disponible")
        self.objects[(collection, obj["metadata"]["name"])] = obj
        return obj

    def wait_job(self, name, *, timeout, cancelled, tick=lambda: None, before_timeout_delete=lambda: None):
        tick()
        stage = name.rsplit("-", 1)[-1]
        if self.on_wait:
            self.on_wait(stage)
        if cancelled():
            return "cancelled"
        return self.outcomes.get(stage, "succeeded")

    def exit_code(self, name):
        return 0 if self.outcomes.get(name.rsplit("-", 1)[-1], "succeeded") == "succeeded" else 1

    def job_diagnostic(self, name):
        return "scan:Error:exit1"

    def log_tail(self, name):
        return "línea de prueba"

    def delete(self, collection, name):
        self.deleted.append((collection, name))
        self.objects.pop((collection, name), None)

    def wait_deleted(self, name, timeout=60):
        if self.fail_delete:
            raise RuntimeError("El Job no confirmó su eliminación")

    def list(self, collection, selector):
        return [o for (c, _), o in self.objects.items() if c == collection]


class ResilienciaTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()
        self.images = worker.MOTOR_IMAGES
        worker.MOTOR_IMAGES = {"cdxgen": "a", "semgrep": "b"}
        worker.IMAGE = config.REGISTRY + "/omega-v2-backend@sha256:" + "c" * 64

    def tearDown(self):
        worker.MOTOR_IMAGES = self.images
        data.ROOT = self.original
        self.temp.cleanup()

    def running(self):
        eid = data.create("demo", "normal")
        row = data.claim()
        self.assertEqual(row["id"], eid)
        return row

    def test_cancelar_en_cola_es_terminal_e_idempotente(self):
        eid = data.create("demo", "normal")
        self.assertTrue(data.cancel(eid))
        self.assertEqual(data.state(eid), "cancelled")
        self.assertFalse(data.cancel(eid))
        data.set_state(eid, "succeeded", "no debe aplicarse")
        self.assertEqual(data.state(eid), "cancelled")
        self.assertIsNone(data.claim())  # nunca se ejecuta

    def test_cancelar_en_cada_etapa_limpia_todo(self):
        for stage in ("prepare", "scan", "collect"):
            with self.subTest(stage=stage):
                row = self.running()
                kube = FakeKube(on_wait=lambda s, st=stage, eid=row["id"]: data.cancel(eid) if s == st else None)
                result = worker.process_engine(kube, row, "cdxgen")
                self.assertEqual(result, "cancelled")
                self.assertFalse([k for k in kube.objects if k[0] in (API, PVC)], "quedaron recursos")
                tasks = {t["stage"]: t for t in data.get(row["id"])["tasks"]}
                self.assertEqual(tasks["cleanup"]["state"], "succeeded")
                self.assertIsNotNone(tasks[stage]["heartbeat"])

    def test_cancelacion_nunca_termina_en_succeeded(self):
        row = self.running()
        data.cancel(row["id"])
        kube = FakeKube()
        original = worker.Kubernetes
        worker.Kubernetes = lambda: kube
        try:
            worker.evaluate(row)
        finally:
            worker.Kubernetes = original
        self.assertEqual(data.state(row["id"]), "cancelled")

    def test_worker_consulta_cluster_ip_y_solo_la_envia_a_transferencias(self):
        eid = data.create("demo", "normal", motors=["cdxgen", "semgrep"])
        row = data.claim()
        self.assertEqual(row["id"], eid)
        received = []
        kube = FakeKube()
        service_client = Kubernetes.__new__(Kubernetes)
        with patch.object(service_client, "get", return_value={"spec": {
            "clusterIP": "10.43.17.29", "ports": [{"name": "http", "port": 8080}],
        }}) as get, patch.object(kube, "create", wraps=kube.create) as create, \
                patch.object(kube, "core_service_url", service_client.core_service_url, create=True), \
                patch.object(worker, "Kubernetes", return_value=kube), \
                patch.object(worker.config, "CORE_URL", worker.config.DEFAULT_CORE_URL):
            worker.evaluate(row)
            get.assert_called_once_with(CORE_SERVICES, "omega-v2-core")
            for call in create.call_args_list:
                if call.args[0] == API:
                    container = call.args[1]["spec"]["template"]["spec"]["containers"][0]
                    env = {item["name"]: item["value"] for item in container["env"]}
                    received.append((container["name"], env.get("OMEGA_CORE_URL")))

        self.assertEqual(set(received), {("prepare", "http://10.43.17.29:8080"),
                                         ("collect", "http://10.43.17.29:8080"), ("scan", None)})
        self.assertEqual(data.state(row["id"]), "succeeded")
        self.assertEqual(kube.objects, {})

    def test_timeout_y_error_de_api(self):
        row = self.running()
        self.assertEqual(worker.process_engine(FakeKube(outcomes={"scan": "timed_out"}), row, "semgrep"), "timed_out")
        task = [t for t in data.get(row["id"])["tasks"] if t["stage"] == "scan" and t["motor"] == "semgrep"][0]
        self.assertEqual(task["state"], "timed_out")
        self.assertIn("exit1", task["detail"])
        self.assertEqual(worker.process_engine(FakeKube(fail_create=True), row, "cdxgen"), "failed")

    def test_limpieza_incompleta_no_se_disfraza(self):
        row = self.running()
        result = worker.process_engine(FakeKube(fail_delete=True), row, "cdxgen")
        self.assertEqual(result, "cleanup_failed")
        cleanup = [t for t in data.get(row["id"])["tasks"] if t["stage"] == "cleanup"][0]
        self.assertEqual(cleanup["state"], "cleanup_failed")

    def test_codigo_de_salida_y_duracion(self):
        row = self.running()
        worker.process_engine(FakeKube(), row, "cdxgen")
        scan = [t for t in data.get(row["id"])["tasks"] if t["stage"] == "scan"][0]
        self.assertEqual(scan["exit_code"], 0)
        self.assertIsNotNone(scan["duration_s"])
        self.assertTrue(scan["job"].endswith("-cdxgen-scan"))

    def test_reinicio_del_worker_no_duplica_ejecuciones(self):
        row = self.running()
        data.start_task(row["id"], "cdxgen", "scan")
        worker.recover_stale()
        self.assertEqual(data.state(row["id"]), "failed")
        self.assertEqual(data.get(row["id"])["tasks"][0]["state"], "interrupted")
        self.assertIsNone(data.claim())

    def test_reconciliador_respeta_activas_y_ajenas(self):
        activa = self.running()
        terminada = self.running()
        data.set_state(terminada["id"], "failed", "x")
        kube = FakeKube()
        for eid in (activa["id"], terminada["id"]):
            base = worker.volume_name(eid, "semgrep")
            for coll, name, role in ((API, base + "-scan", "scanner"), (PVC, base, "workspace"),
                                     (SECRET, worker.credential_name(eid), "credential")):
                labels = {"app.kubernetes.io/part-of": "omega-v2", "omega-evaluation": eid, "omega-role": role}
                kube.objects[(coll, name)] = {"metadata": {"name": name, "labels": labels}}
        labels = {"app.kubernetes.io/part-of": "omega-v2", "omega-evaluation": terminada["id"],
                  "omega-role": "workspace"}
        kube.objects[(PVC, "ajeno")] = {"metadata": {"name": "ajeno", "labels": labels}}
        kube.fail_delete = True
        self.assertEqual(worker.reconcile(kube), 0)
        self.assertIn((PVC, worker.volume_name(terminada["id"], "semgrep")), kube.objects)
        kube.fail_delete = False
        self.assertEqual(worker.reconcile(kube), 2)
        self.assertIn((PVC, "ajeno"), kube.objects)
        self.assertEqual(sum(activa["id"][3:] in name for _, name in kube.objects), 3)


if __name__ == "__main__":
    unittest.main()
