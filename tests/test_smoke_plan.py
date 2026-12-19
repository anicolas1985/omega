import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Plan(unittest.TestCase):
    def setUp(self):
        self.plan = runpy.run_path(str(ROOT / "ops/omega/smoke-plan.py"))["plan"]

    def test_rapido(self):
        self.assertEqual(set(self.plan("rapido")), {"interfaz","sesion","api","red","gitleaks"})
        self.assertLessEqual(max(self.plan("rapido").values()), 150)

    def test_full_y_reintento(self):
        full = self.plan("full")
        self.assertTrue({"agenda","sast","scorecard-test","integracion","grype","osv","checkov"} <= full.keys())
        self.assertEqual(list(self.plan("osv")), ["osv"])
        with self.assertRaises(ValueError):
            self.plan("desconocido")

    def test_un_fallo_no_cancela_otras_pruebas(self):
        import os
        import tempfile
        from unittest.mock import patch
        from contextlib import redirect_stdout
        from io import StringIO

        main = runpy.run_path(str(ROOT / "ops/omega/smoke-plan.py"))["main"]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "resultados.csv"
            def execute(name, limit):
                return name, int(name == "api"), 1, Path(__file__)
            with patch.dict(main.__globals__, run=execute), redirect_stdout(StringIO()), \
                    patch.dict(os.environ, OMEGA_E2E_TIMINGS_FILE=str(path), GITHUB_STEP_SUMMARY=""):
                self.assertEqual(main("full"), 1)
                self.assertEqual(main("rapido"), 1)
                self.assertIn("api,1,", path.read_text())
                self.assertIn("gitleaks,0,", path.read_text())
                self.assertEqual(main("grype"), 0)

    def test_motor_unico_y_aislamiento_desa(self):
        import os
        import tempfile
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            def helper(name, content):
                file = base / name
                file.write_text("#!/bin/bash\nset -eu\n" + content)
                file.chmod(0o755)
            helper("kubectl", r"""
case "$*" in
  *omega-exec-desa*pods*) echo 12 ;;
  *) exit 2 ;;
esac
""")
            helper("curl", r"""
case "$*" in
  *controls*) echo '{"controls":[{"id":"secret","motor":"gitleaks"},{"id":"sast","motor":"semgrep"}]}' ;;
  */artifacts/gitleaks*) echo ok ;;
  */evaluations/ev-*) echo '{"state":"succeeded","motors":["gitleaks"],"artifacts":["a"],"requested_by":"smoke.analista","tasks":[{"motor":"gitleaks","stage":"scan","state":"succeeded","execution_details":{"command":"scan","image":"image@sha256:abcdef","uid":10001}}]}' ;;
  */evaluations*) [[ "$*" == *secret* && "$*" != *sast* ]] && echo '{"id":"ev-12345678901234567890"}' ;;
  *) exit 2 ;;
esac
""")
            script = base / "smoke-cleanbreak.sh"
            script.write_bytes((ROOT / "ops/omega" / script.name).read_bytes())
            (base / "check-ephemeral-pods.py").write_text("import os; assert os.environ['EXEC_NS']=='omega-exec-desa'")
            result = subprocess.run(["bash", str(script), "gitleaks"], timeout=10,
                env=dict(os.environ, BASE="http://localhost", SMOKE_DIR=d, OMEGA_TARGET="desa",
                         KUBE_CONTEXT="fake", PATH=d + ":" + os.environ["PATH"]),
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("1 artefactos", result.stdout)
