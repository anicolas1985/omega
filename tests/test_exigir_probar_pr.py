import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "ops/omega/exigir-probar-pr.sh"
# gh falso: responde según la ruta pedida; --jq se ignora porque el script ya recibe el valor final.
GH = """#!/usr/bin/env bash
case "$2" in
  */pulls) printf '%s' "$PR_HEAD" ;;
  */check-runs*) printf '%s' "$CONCLUSION" ;;
esac
"""


class ExigirProbar(unittest.TestCase):
    def correr(self, head, conclusion):
        with tempfile.TemporaryDirectory() as tmp:
            gh = Path(tmp) / "gh"
            gh.write_text(GH)
            gh.chmod(0o755)
            env = {**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"], "PR_HEAD": head, "CONCLUSION": conclusion}
            return subprocess.run(["bash", str(SCRIPT), "o/r", "abc"], env=env, capture_output=True, text=True)

    def test_pr_con_probar_verde_pasa(self):
        self.assertEqual(self.correr("def", "success").returncode, 0)

    def test_pr_con_probar_rojo_corta(self):
        r = self.correr("def", "failure")
        self.assertEqual(r.returncode, 2)
        self.assertIn("failure", r.stderr)

    def test_push_sin_pr_corta(self):
        r = self.correr("", "success")
        self.assertEqual(r.returncode, 2)
        self.assertIn("sin PR", r.stderr)


class PasoEnElJobCorrecto(unittest.TestCase):
    def test_el_paso_corre_en_publicar_con_permiso_de_leer_checks(self):
        import yaml
        flujo = yaml.safe_load((SCRIPT.parents[2] / ".github/workflows/omega-ci-cd.yml").read_text())
        jobs = [nombre for nombre, job in flujo["jobs"].items()
                if any("exigir-probar-pr.sh" in paso.get("run", "") for paso in job.get("steps", []))]
        self.assertEqual(jobs, ["publicar"])
        self.assertEqual(flujo["jobs"]["publicar"]["permissions"]["checks"], "read")


if __name__ == "__main__":
    unittest.main()
