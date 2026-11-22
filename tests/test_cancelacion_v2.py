"""Cancelación cooperativa real del DAG y de Kubernetes Jobs (sin clúster)."""
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path

from escaner.planificador_v2 import Plan, Resultado, Tarea, ejecutar_plan
from escaner.runner_k8s_v2 import RunnerKubernetes

HASH = "a" * 64
IMAGENES = {k: "ghcr.io/anicolas1985/omega-v2-" + k + "@sha256:" + HASH
            for k in ("cdxgen", "semgrep", "trivy")}


class APIControlada:
    def __init__(self, fallar_delete=False):
        self.creados = []
        self.eliminados = []
        self.fallar_delete = fallar_delete

    def create_job(self, ns, manifest):
        self.creados.append(manifest)

    def get_job(self, ns, name):
        if name in self.eliminados:
            raise urllib.error.HTTPError("https://kubernetes.invalid", 404, "Not Found", {}, None)
        return {"status": {"active": 1}}

    def delete_job(self, ns, name):
        if self.fallar_delete:
            raise urllib.error.HTTPError("https://kubernetes.invalid", 403, "Forbidden", {}, None)
        self.eliminados.append(name)

    def pods(self, ns, name):
        return [] if name in self.eliminados else [{"metadata": {"name": "activo"}}]


class ContratosCancelacion(unittest.TestCase):
    def test_cancelacion_antes_de_planificar(self):
        plan = Plan([Tarea("a", "semgrep"), Tarea("b", "cdxgen", despues=("a",))])
        resultados = ejecutar_plan(plan, lambda *_: self.fail("no ejecutar"), cancelado=lambda: True)
        self.assertEqual({k: v.estado for k, v in resultados.items()},
                         {"a": "cancelled", "b": "cancelled"})

    def test_cancelacion_durante_primera_tarea_no_lanza_dependientes(self):
        aviso = threading.Event()
        invocados = []
        plan = Plan([Tarea("a", "semgrep"), Tarea("b", "cdxgen", despues=("a",))])
        def motor(t, _):
            invocados.append(t.id)
            aviso.set()
            return Resultado("cancelled", motivo="Job eliminado")
        r = ejecutar_plan(plan, motor, paralelo=1, cancelado=aviso.is_set)
        self.assertEqual(invocados, ["a"])
        self.assertEqual(r["a"].estado, "cancelled")
        self.assertEqual(r["b"].estado, "cancelled")

    def test_cancelled_rechaza_artefactos(self):
        with self.assertRaises(ValueError):
            Resultado("cancelled", {"sbom": "/tmp/no-publicar"})

    def test_preflight_cancelado_no_crea_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            (raiz / "repos" / "demo").mkdir(parents=True)
            api = APIControlada()
            runner = RunnerKubernetes(api, raiz, IMAGENES, free_min=0)
            r = runner.ejecutar(Tarea("cdxgen", "cdxgen", produce=("sbom",)),
                               {}, evaluacion="eval-01", repo="demo", cancelado=lambda: True)
            self.assertEqual(r.estado, "cancelled")
            self.assertFalse(api.creados)

    def test_cancelacion_running_elimina_job_y_confirma(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            (raiz / "repos" / "demo").mkdir(parents=True)
            api = APIControlada()
            runner = RunnerKubernetes(api, raiz, IMAGENES, free_min=0)
            n = iter([False, True])
            r = runner.ejecutar(Tarea("cdxgen", "cdxgen", produce=("sbom",)),
                               {}, evaluacion="eval-01", repo="demo",
                               cancelado=lambda: next(n))
            self.assertEqual(r.estado, "cancelled")
            self.assertEqual(len(api.creados), 1)
            self.assertEqual(len(api.eliminados), 1)
            self.assertFalse(r.artefactos)
            self.assertTrue((raiz / "evaluaciones" / "eval-01" / "cdxgen" / "estado-job.json").is_file())

    def test_timeout_elimina_job_en_lugar_de_dejarlo_colgado(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            (raiz / "repos" / "demo").mkdir(parents=True)
            api = APIControlada()
            runner = RunnerKubernetes(api, raiz, IMAGENES, free_min=0, timeout=0)
            r = runner.ejecutar(Tarea("cdxgen", "cdxgen", produce=("sbom",)),
                               {}, evaluacion="eval-01", repo="demo")
            self.assertEqual(r.estado, "timeout")
            self.assertEqual(len(api.eliminados), 1)

    def test_no_declarar_cancelado_si_kubernetes_denego_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            (raiz / "repos" / "demo").mkdir(parents=True)
            api = APIControlada(fallar_delete=True)
            runner = RunnerKubernetes(api, raiz, IMAGENES, free_min=0)
            n = iter([False, True])
            r = runner.ejecutar(Tarea("cdxgen", "cdxgen", produce=("sbom",)),
                               {}, evaluacion="eval-01", repo="demo",
                               cancelado=lambda: next(n))
            self.assertEqual(r.estado, "failed")
            self.assertIn("no se confirmó", r.motivo)


if __name__ == "__main__":
    unittest.main()
