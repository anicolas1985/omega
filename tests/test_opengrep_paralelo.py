"""Opengrep como motor propio y en paralelo con Semgrep."""
import json
import re
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from omega import analisis, config, data, engines, extended, worker

RAIZ = Path(__file__).resolve().parent.parent
DIGEST = config.REGISTRY + "/omega-v2-opengrep@sha256:" + "e" * 64  # Digest falso para aislar el contrato.
COMANDO = ["opengrep", "scan", "--config", "/reglas/omega-flujos.yml", "--config", "/reglas/owasp",
           "--config", "/reglas/llm", "--config", "/reglas/auth", "--enable-interfile", "--jobs", "2", "--sarif", "--output", "/salida/opengrep.sarif", "--quiet", "/repo"]


def con_digest():
    return mock.patch.object(extended, "images", return_value={"opengrep": DIGEST})


class ContratoOpengrep(unittest.TestCase):
    def test_contrato_independiente_de_semgrep(self):
        contrato = engines.CONTRACTS["opengrep"]
        self.assertEqual(contrato["depends"], [])
        self.assertEqual(contrato["output"], "opengrep.sarif")
        self.assertEqual(contrato["capabilities"], ["Flujo de datos"])
        self.assertEqual(engines.scan_command("opengrep"), COMANDO)
        self.assertNotIn("--metrics", COMANDO)  # Opengrep lo rechaza.
        self.assertNotIn("opengrep", engines.CONTRACTS["semgrep"]["depends"])
        self.assertEqual(engines.CONTRACTS["semgrep"]["command"][0], "semgrep")
        self.assertEqual(engines.capabilities_for("opengrep", ["opengrep"]), ["Flujo de datos"])

    def test_comando_carga_flujos_owasp_llm_y_auth(self):
        comando = engines.scan_command("opengrep")
        configs = [comando[i + 1] for i, a in enumerate(comando) if a == "--config"]
        self.assertEqual(configs, ["/reglas/omega-flujos.yml", "/reglas/owasp", "/reglas/llm", "/reglas/auth"])

    def test_el_control_tiene_etiqueta_propia(self):
        etiqueta, motor = engines.CHECKS["opengrep"]
        self.assertEqual(motor, "opengrep")
        self.assertEqual(etiqueta, "Flujo de datos entre archivos · Opengrep")
        self.assertEqual(extended.check_languages("opengrep", "opengrep"),
                         {"python", "javascript", "typescript", "java", "csharp"})

    def test_digest_fijado_habilita_opengrep_en_el_manifiesto(self):
        self.assertIn("opengrep", extended.images())
        self.assertIn("opengrep", engines.enabled_names())
        self.assertIn("opengrep", engines.enabled_images())
        self.assertIn("opengrep", engines.coverage_plan()["Flujo de datos"])
        manifiesto = engines.release_manifest()
        self.assertIn("opengrep", manifiesto["engines"])
        self.assertIn("opengrep", engines.CONTRACTS)

    def test_con_digest_de_prueba_entra_en_manifiesto_y_cobertura(self):
        with con_digest():
            self.assertEqual(engines.enabled_images()["opengrep"], DIGEST)
            self.assertIn("opengrep", engines.enabled_names())
            self.assertIn("opengrep", engines.coverage_plan()["Flujo de datos"])
            self.assertNotIn("opengrep", engines.coverage_plan()["SAST"])
            motor = engines.release_manifest()["engines"]["opengrep"]
            self.assertEqual((motor["image"], motor["command"], motor["depends"]), (DIGEST, COMANDO, []))

    def test_lock_con_digest_de_otro_motor_es_rechazado(self):
        with tempfile.TemporaryDirectory() as t:
            lock = Path(t) / "lock.json"
            lock.write_text(json.dumps({"opengrep": config.REGISTRY + "/omega-v2-semgrep@sha256:" + "e" * 64}))
            with mock.patch.object(extended, "LOCK", lock), self.assertRaises(ValueError):
                extended.images()

    def test_dockerfile_y_workflow_de_opengrep(self):
        og = (RAIZ / "motores/opengrep/Dockerfile").read_text()
        self.assertIn("COPY motores/opengrep/reglas-flujos.yml /reglas/omega-flujos.yml", og)
        self.assertIn('ENTRYPOINT ["opengrep"]', og)
        self.assertIn("USER 10001:10001", og)
        self.assertNotIn("pip install", og)
        flujo = (RAIZ / ".github/workflows/omega-opengrep-imagen.yml").read_text()
        self.assertIn("omega-v2-opengrep", flujo)
        self.assertIn("verify-blob", flujo)

    def test_job_de_opengrep_con_los_mismos_limites_que_semgrep(self):
        from omega.kube import job_spec
        eid = "ev-" + "a" * 20
        job = lambda motor: job_spec(eid, motor, "scan", config.REGISTRY + "/omega-v2-" + motor + "@sha256:" + "a" * 64,
                                     config.REGISTRY + "/omega-backend@sha256:" + "c" * 64)
        og, sg = (job(m)["spec"]["template"]["spec"]["containers"][0] for m in ("opengrep", "semgrep"))
        self.assertEqual(og["resources"], sg["resources"])
        self.assertEqual(og["command"], COMANDO)
        # --jobs sigue el límite de CPU del Job: no usa los 8 hilos por defecto de Opengrep.
        self.assertEqual(og["command"][og["command"].index("--jobs") + 1], og["resources"]["limits"]["cpu"])


class AnalisisSarifOpengrep(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def test_sarif_de_opengrep_se_valida_y_produce_hallazgos_de_flujo(self):
        sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Opengrep", "rules": []}}, "results": [{
            "ruleId": "reglas.omega-flujo-java-sqli", "level": "error", "message": {"text": "flujo"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a/Dao.java"},
                                                "region": {"startLine": 7, "startColumn": 3}}}]}]}]}
        with con_digest():
            eid = data.create("demo", "normal", motors=["opengrep"])
            with self.assertRaises(Exception):
                data.store_result(eid, "opengrep", json.dumps({"engine": "opengrep", "schema": 1, "findings": []}).encode())
            data.store_result(eid, "opengrep", json.dumps(sarif).encode())
            informe = analisis.analyze(eid, enrich=False)
        hallazgos = [f for f in informe["findings"] if f["engine"] == "opengrep"]
        self.assertEqual([(f["capability"], f["path"], f["line"], f["motores"]) for f in hallazgos],
                         [("Flujo de datos", "a/Dao.java", 7, ["opengrep"])])
        self.assertFalse([i for i in informe.get("issues", []) if "pasada" in i])


class OpengrepEnParalelo(unittest.TestCase):
    """Semgrep y Opengrep no dependen entre sí: el Worker los lanza juntos mientras haya cupo."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def correr(self, motores, cupo):
        """Corre el DAG; cada motor espera en una barrera a que arranquen todos los que entran en el cupo."""
        eid = data.create("demo", "normal")
        data.set_state(eid, "running")
        juntos = min(cupo, len(motores))
        barrera = threading.Barrier(juntos)
        arrancaron = []

        def runner(_kube, _evaluacion, motor):
            arrancaron.append(motor)
            try:
                barrera.wait(timeout=10)
            except threading.BrokenBarrierError:
                return "failed"
            return "succeeded"

        with con_digest(), mock.patch.object(worker, "MOTOR_IMAGES", {m: "img" for m in motores}), \
                mock.patch.object(worker.config, "WORKER_MAX_MOTORES", cupo):
            return worker.run_dag(None, {"id": eid}, runner), arrancaron

    def test_semgrep_y_opengrep_arrancan_juntos_con_el_cupo_por_defecto(self):
        self.assertEqual(config.WORKER_MAX_MOTORES, 3)
        resultados, _ = self.correr(["cdxgen", "semgrep", "opengrep"], config.WORKER_MAX_MOTORES)
        self.assertEqual(resultados, {"cdxgen": "succeeded", "semgrep": "succeeded", "opengrep": "succeeded"})

    def test_cupo_de_kubernetes_corre_semgrep_opengrep_y_cdxgen_sin_bloquear(self):
        # Decisión (22/12/2026): servidor de 8 GiB y 4 CPU, un motor a la vez; los demás esperan su turno, no fallan.
        texto = (RAIZ / "infra/k8s/omega-system/deployment.yaml").read_text()
        cupo = int(re.search(r"OMEGA_WORKER_MAX_MOTORES\n\s+value: \"(\d+)\"", texto).group(1))
        self.assertGreaterEqual(cupo, 1)
        resultados, _ = self.correr(["cdxgen", "semgrep", "opengrep"], cupo)
        self.assertEqual(set(resultados.values()), {"succeeded"})

    def test_cupo_2_de_docker_local_lanza_semgrep_y_opengrep_juntos_si_no_hay_cdxgen(self):
        texto = (RAIZ / "docker/compose.yaml").read_text()
        cupo = int(re.search(r"OMEGA_WORKER_MAX_MOTORES: \$\{OMEGA_MAX_MOTORES:-(\d+)\}", texto).group(1))
        self.assertEqual(cupo, 2)
        resultados, _ = self.correr(["semgrep", "opengrep"], cupo)
        self.assertEqual(set(resultados.values()), {"succeeded"})

    def test_cupo_2_con_cdxgen_deja_a_opengrep_en_cola_sin_bloquearlo(self):
        # Decisión: Docker local queda en 2 (cada Job tiene 2 CPU); el tercer motor espera un lugar, no falla.
        eid = data.create("demo", "normal")
        data.set_state(eid, "running")
        candado, activos, maximo, orden = threading.Lock(), [0], [0], []

        def runner(_kube, _evaluacion, motor):
            with candado:
                orden.append(motor)
                activos[0] += 1
                maximo[0] = max(maximo[0], activos[0])
            threading.Event().wait(0.2)
            with candado:
                activos[0] -= 1
            return "succeeded"

        with con_digest(), mock.patch.object(worker, "MOTOR_IMAGES", {m: "img" for m in ("cdxgen", "semgrep", "opengrep")}), \
                mock.patch.object(worker.config, "WORKER_MAX_MOTORES", 2):
            resultados = worker.run_dag(None, {"id": eid}, runner)
        self.assertEqual(set(resultados.values()), {"succeeded"})
        self.assertEqual(maximo[0], 2)
        self.assertEqual(orden[2], "opengrep")


if __name__ == "__main__":
    unittest.main()
