import importlib.util
import json
import unittest
from pathlib import Path

from omega import engines, extended

RAIZ = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("omega_additional_runner", RAIZ / "motores/adicionales/run.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class MotoresSecretos(unittest.TestCase):
    def test_catalogo_y_contratos(self):
        for name in ("gitleaks", "trufflehog"):
            with self.subTest(engine=name):
                self.assertEqual(extended.CATALOG[name][1], "Secretos")
                self.assertEqual(engines.CONTRACTS[name]["command"], ["/opt/omega-scan", name])
                self.assertEqual(runner.GROUPS[name], "secretos")

    def test_gitleaks_normaliza_sin_campos_secretos(self):
        canario = "CANARY_SECRET_DO_NOT_PERSIST"
        finding = runner.normalizar_gitleaks({"RuleID": "generic-api-key", "File": "src/config.py",
                                                "StartLine": 17, "Secret": canario, "Match": canario,
                                                "Description": canario})
        self.assertEqual(finding["path"], "src/config.py")
        self.assertEqual(finding["line"], 17)
        self.assertNotIn(canario, json.dumps(finding))

    def test_trufflehog_normaliza_sin_datos_de_credencial(self):
        canario = "CANARY_SECRET_DO_NOT_PERSIST"
        finding = runner.normalizar_trufflehog({
            "DetectorName": "AWS", "Raw": canario, "RawV2": canario, "Redacted": canario,
            "SourceMetadata": {"Data": {"Filesystem": {"file": "/repo/src/config.py", "line": 9}}},
        })
        self.assertEqual(finding["path"], "src/config.py")
        self.assertEqual(finding["line"], 9)
        self.assertNotIn(canario, json.dumps(finding))

    def test_normalizadores_descartan_rutas_fuera_del_repositorio(self):
        self.assertIsNone(runner.normalizar_gitleaks({"File": "../../secreto", "StartLine": 1}))
        self.assertIsNone(runner.normalizar_trufflehog({
            "SourceMetadata": {"Data": {"Filesystem": {"file": "/repo/../../etc/passwd", "line": 2}}}
        }))
        self.assertIsNone(runner.normalizar_trufflehog({
            "SourceMetadata": {"Data": {"Filesystem": {"file": "/etc/passwd", "line": 2}}}
        }))

    def test_publicacion_fija_versiones_y_digests_de_los_archivos(self):
        workflow = (RAIZ / ".github/workflows/omega-motores-adicionales.yml").read_text()
        self.assertRegex(workflow, r"gitleaks_8\.30\.1_linux_x64\.tar\.gz")
        self.assertRegex(workflow, r"551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb")
        self.assertRegex(workflow, r"trufflehog_3\.100\.1_linux_amd64\.tar\.gz")
        self.assertRegex(workflow, r"b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69")

    def test_admision_permite_ambos_motores_en_sus_recetas_fijas(self):
        policy = (RAIZ / "infra/k8s/omega-exec/job-admission.yaml").read_text()
        for name in ("gitleaks", "trufflehog"):
            with self.subTest(engine=name):
                self.assertGreaterEqual(policy.count(name), 5)
                self.assertIn("/opt/omega-scan", policy)


if __name__ == "__main__":
    unittest.main()
