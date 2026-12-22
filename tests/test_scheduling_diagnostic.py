import unittest

from omega.kube import Kubernetes, explicar


class SchedulingDiagnosticTest(unittest.TestCase):
    def test_known_causes_are_reported_without_raw_messages(self):
        kube = object.__new__(Kubernetes)
        kube.get = lambda *_: {}
        for message, expected in (
            ("0/1 nodes are available: 1 Insufficient ephemeral-storage. privado", "Almacenamiento efímero"),
            ("0/1 nodes are available: 1 Insufficient memory.", "memoria"),
            ("0/1 nodes are available: 1 Insufficient cpu.", "CPU"),
            ("pod has unbound immediate PersistentVolumeClaims", "PVC"),
        ):
            with self.subTest(message=message):
                kube.list = lambda *_: [{"status": {"conditions": [
                    {"type": "PodScheduled", "status": "False", "reason": "Unschedulable",
                     "message": message}]}}]
                detail = kube.job_diagnostic("job")
                self.assertIn(expected, detail)
                self.assertIn("Unschedulable", detail)
                self.assertNotIn("privado", detail)

    def test_unknown_message_remains_generic(self):
        detail = explicar(["pod:Unschedulable"])
        self.assertIn("No hay nodo apto", detail)
