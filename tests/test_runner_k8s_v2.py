"""Contratos del runner Kubernetes, sin necesidad de un clúster real."""
import json
import tempfile
import unittest
from pathlib import Path

from escaner.planificador_v2 import Tarea
from escaner.runner_k8s_v2 import (RunnerKubernetes, job_spec,
                                    leer_manifest_dict, validar_salida)

HASH = "a" * 64
IMAGENES = {
    "cdxgen": "ghcr.io/anicolas1985/omega-v2-cdxgen@sha256:" + HASH,
    "semgrep": "ghcr.io/anicolas1985/omega-v2-semgrep@sha256:" + HASH,
    "trivy": "ghcr.io/anicolas1985/omega-v2-trivy@sha256:" + HASH,
}


class APIProbada:
    def __init__(self, datos: Path, salida: dict):
        self.datos = datos
        self.salida = salida
        self.creados = []

    def create_job(self, namespace, manifest):
        self.creados.append(manifest)
        tarea = manifest["metadata"]["labels"]["omega-tarea"]
        evaluacion = manifest["metadata"]["labels"]["omega-evaluacion"]
        archivo = {"cdxgen": "sbom.cdx.json", "semgrep": "semgrep.sarif",
                   "trivy-sca": "trivy-sca.json"}[tarea]
        ruta = self.datos / "evaluaciones" / evaluacion / tarea / archivo
        ruta.write_text(json.dumps(self.salida), encoding="utf-8")
        return manifest

    def get_job(self, namespace, nombre):
        return {"status": {"succeeded": 1}}

    def pods(self, namespace, nombre):
        return [{"metadata": {"name": "pod-de-prueba"}}]


class TestKubernetesRunner(unittest.TestCase):
    def test_rechaza_imagen_ajena_y_tag_mutable(self):
        tarea = Tarea("cdxgen", "cdxgen", produce=("sbom",))
        for imagen in ("ghcr.io/anicolas1985/omega:latest", "alguien/cdxgen@sha256:" + HASH,
                       IMAGENES["semgrep"]):
            with self.subTest(imagen=imagen), self.assertRaises(ValueError):
                job_spec(tarea, imagen, "eval-001", "repo-uno")

    def test_rechaza_rutas_con_traversal(self):
        tarea = Tarea("cdxgen", "cdxgen", produce=("sbom",))
        with self.assertRaises(ValueError):
            job_spec(tarea, IMAGENES["cdxgen"], "eval-001", "../secreto")

    def test_job_aislado_sin_token_ni_root(self):
        tarea = Tarea("semgrep", "semgrep", produce=("semgrep-sarif",))
        job = job_spec(tarea, IMAGENES["semgrep"], "eval-001", "repo-uno")
        spec = job["spec"]["template"]["spec"]
        self.assertEqual(spec["automountServiceAccountToken"], False)
        self.assertEqual(spec["securityContext"]["runAsUser"], 10001)
        self.assertTrue(spec["containers"][0]["securityContext"]["readOnlyRootFilesystem"])
        self.assertTrue(spec["containers"][0]["volumeMounts"][0]["readOnly"])
        self.assertEqual(spec["restartPolicy"], "Never")
        self.assertEqual(job["spec"]["backoffLimit"], 0)
        self.assertNotIn("envFrom", spec["containers"][0])

    def test_trivy_recibe_sbom_y_cache_offline(self):
        tarea = Tarea("trivy-sca", "trivy", consume=("sbom",), produce=("trivy-sca-json",))
        job = job_spec(tarea, IMAGENES["trivy"], "eval-001", "repo-uno")
        c = job["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("--offline-scan", c["command"])
        self.assertIn("/entradas/sbom.cdx.json", c["command"])
        self.assertIn("/bases/trivy", [x["mountPath"] for x in c["volumeMounts"]])

    def test_manifest_release_completo(self):
        self.assertEqual(leer_manifest_dict(IMAGENES), IMAGENES)
        with self.assertRaises(ValueError):
            leer_manifest_dict({"cdxgen": IMAGENES["cdxgen"]})

    def test_bloquea_por_espacio_insuficiente_sin_crear_jobs(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            (raiz / "repos" / "demo").mkdir(parents=True)
            api = APIProbada(raiz, {})
            r = RunnerKubernetes(api, raiz, IMAGENES, free_min=10**19)
            resultado = r.ejecutar(Tarea("semgrep", "semgrep", produce=("semgrep-sarif",)),
                                  {}, evaluacion="eval-01", repo="demo")
            self.assertEqual(resultado.estado, "blocked")
            self.assertEqual(api.creados, [])

    def test_valida_sbom_y_evidencia(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            (raiz / "repos" / "demo").mkdir(parents=True)
            api = APIProbada(raiz, {"bomFormat": "CycloneDX", "components": []})
            r = RunnerKubernetes(api, raiz, IMAGENES, free_min=0)
            resultado = r.ejecutar(Tarea("cdxgen", "cdxgen", produce=("sbom",)),
                                  {}, evaluacion="eval-01", repo="demo")
            self.assertEqual(resultado.estado, "succeeded")
            self.assertEqual(set(resultado.artefactos), {"sbom"})
            evidencia = raiz / "evaluaciones" / "eval-01" / "cdxgen" / "evidencia.json"
            self.assertIn("sha256", json.loads(evidencia.read_text()))

    def test_salida_invalida_no_es_exito(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            (raiz / "repos" / "demo").mkdir(parents=True)
            api = APIProbada(raiz, {"desconocido": []})
            r = RunnerKubernetes(api, raiz, IMAGENES, free_min=0)
            resultado = r.ejecutar(Tarea("cdxgen", "cdxgen", produce=("sbom",)),
                                  {}, evaluacion="eval-01", repo="demo")
            self.assertEqual(resultado.estado, "failed")

    def test_trivy_bloquea_sin_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            (raiz / "repos" / "demo").mkdir(parents=True)
            origen = raiz / "evaluaciones" / "eval-01" / "cdxgen"
            origen.mkdir(parents=True)
            (origen / "sbom.cdx.json").write_text('{"bomFormat":"CycloneDX","components":[]}')
            api = APIProbada(raiz, {"SchemaVersion": 2, "Results": []})
            r = RunnerKubernetes(api, raiz, IMAGENES, free_min=0)
            tarea = Tarea("trivy-sca", "trivy", consume=("sbom",), produce=("trivy-sca-json",))
            res = r.ejecutar(tarea, {"sbom": str(origen / "sbom.cdx.json")}, evaluacion="eval-01", repo="demo")
            self.assertEqual(res.estado, "blocked")
            self.assertEqual(api.creados, [])


if __name__ == "__main__":
    unittest.main()
