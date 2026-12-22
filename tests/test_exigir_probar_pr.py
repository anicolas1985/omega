import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "ops/omega/exigir-probar-pr.sh"
# gh falso: aplica el --jq real a la respuesta; cada consulta de checks consume una línea de CHECKS, menos la última.
GH = """#!/usr/bin/env bash
case "$2" in
  */pulls) printf '%s' "$PR_HEAD" ;;
  */check-runs*)
    head -1 "$CHECKS" | jq -r "$4"
    [[ "$(wc -l < "$CHECKS")" -le 1 ]] || sed -i 1d "$CHECKS" ;;
esac
"""

VERDE = (1, "completed", "success")
ROJO = (2, "completed", "failure")
EN_CURSO = (2, "in_progress", None)


class ExigirProbar(unittest.TestCase):
    def correr(self, head, *respuestas):
        """Cada respuesta es la lista de corridas de `probar`, como (id, estado, conclusión)."""
        with tempfile.TemporaryDirectory() as tmp:
            gh = Path(tmp) / "gh"
            gh.write_text(GH)
            gh.chmod(0o755)
            checks = Path(tmp) / "checks"
            checks.write_text("".join(json.dumps({"check_runs": [
                dict(zip(("id", "status", "conclusion"), c)) for c in r]}) + "\n" for r in respuestas))
            env = {**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"], "PR_HEAD": head,
                   "CHECKS": str(checks), "ESPERA_SEGUNDOS": "0"}
            return subprocess.run(["bash", str(SCRIPT), "o/r", "abc"], env=env, capture_output=True, text=True)

    def test_pr_con_probar_verde_pasa(self):
        self.assertEqual(self.correr("def", [VERDE]).returncode, 0)

    def test_pr_con_probar_rojo_corta(self):
        r = self.correr("def", [ROJO])
        self.assertEqual(r.returncode, 2)
        self.assertIn("failure", r.stderr)

    def test_espera_la_corrida_en_curso_aunque_haya_una_verde_anterior(self):
        r = self.correr("def", [EN_CURSO, VERDE], [EN_CURSO, VERDE], [(2, "completed", "success"), VERDE])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.count("sigue en curso"), 2)

    def test_si_la_corrida_en_curso_termina_en_rojo_corta(self):
        self.assertEqual(self.correr("def", [EN_CURSO, VERDE], [ROJO, VERDE]).returncode, 2)

    def test_si_nunca_termina_corta(self):
        r = self.correr("def", [EN_CURSO])
        self.assertEqual(r.returncode, 2)
        self.assertIn("en curso", r.stderr)

    def test_pr_sin_probar_corta_sin_esperar(self):
        r = self.correr("def", [])
        self.assertEqual(r.returncode, 2)
        self.assertIn("no tiene el check", r.stderr)

    def test_push_sin_pr_corta(self):
        r = self.correr("", [VERDE])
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
