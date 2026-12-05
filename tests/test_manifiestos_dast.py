"""Controles de seguridad del pod de validación dinámica: no deben perderse al editar los manifiestos."""
import glob
import unittest
from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parents[1] / "infra" / "k8s" / "omega-dast"


def documentos(nombre):
    return [d for d in yaml.safe_load_all((RAIZ / nombre).read_text(encoding="utf-8")) if d]


class ManifiestosDast(unittest.TestCase):
    def test_namespace_exige_podsecurity_restricted(self):
        ns = documentos("namespace.yaml")[0]
        self.assertEqual(ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"], "restricted")

    def test_denegacion_total_de_ingreso_y_egreso(self):
        np = documentos("network-policy.yaml")[0]
        self.assertEqual(np["spec"]["podSelector"], {})
        self.assertEqual(set(np["spec"]["policyTypes"]), {"Ingress", "Egress"})
        self.assertNotIn("ingress", np["spec"])
        self.assertNotIn("egress", np["spec"])

    def test_job_sin_token_de_kubernetes_y_con_limite_de_tiempo(self):
        job = documentos("job-validacion.yaml")[0]["spec"]
        self.assertLessEqual(job["activeDeadlineSeconds"], 900)
        pod = job["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertTrue(pod["securityContext"]["runAsNonRoot"])

    def test_cada_contenedor_sin_privilegios_y_con_raiz_de_solo_lectura(self):
        pod = documentos("job-validacion.yaml")[0]["spec"]["template"]["spec"]
        for c in pod["containers"]:
            sc = c["securityContext"]
            self.assertFalse(sc["allowPrivilegeEscalation"], c["name"])
            self.assertEqual(sc["capabilities"]["drop"], ["ALL"], c["name"])
            self.assertTrue(sc["readOnlyRootFilesystem"], c["name"])
            self.assertIn("limits", c["resources"], c["name"])

    def test_los_recursos_de_almacenamiento_efimero_tienen_tope(self):
        pod = documentos("job-validacion.yaml")[0]["spec"]["template"]["spec"]
        for c in pod["containers"]:
            self.assertIn("ephemeral-storage", c["resources"]["limits"], c["name"])


if __name__ == "__main__":
    unittest.main()
