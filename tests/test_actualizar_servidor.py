"""ops/omega/actualizar-servidor.sh con git real y un kubectl falso."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
SCRIPT = RAIZ / "ops/omega/actualizar-servidor.sh"

KUBECTL = r"""#!/usr/bin/env bash
echo "$*" >> "$LOG"
args="$*"
case "$args" in
  *"config current-context"*) echo lab ;;
  *"get applications -o json"*) cat "$APPS" ;;
  *"get application"*"jsonpath"*"sync.revision"*) echo "$SHA []|Synced|Healthy|Succeeded" ;;
  *"get application"*"operationState.phase"*) echo Succeeded ;;
  *"get deployment omega-core"*) echo "reg/omega-backend@sha256:abc" ;;
esac
"""


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class ActualizarServidor(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        origen, self.repo = self.tmp / "origen.git", self.tmp / "repo"
        git(self.tmp, "init", "-q", "--bare", "-b", "desa", str(origen))
        git(self.tmp, "clone", "-q", str(origen), str(self.repo))
        for clave, valor in (("user.email", "t@t"), ("user.name", "t")):
            git(self.repo, "config", clave, valor)
        (self.repo / "ops/omega").mkdir(parents=True)
        shutil.copy(SCRIPT, self.repo / "ops/omega")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "x")
        git(self.repo, "push", "-q", "origin", "HEAD:desa")
        binario = self.tmp / "bin"
        binario.mkdir()
        (binario / "kubectl").write_text(KUBECTL)
        (binario / "kubectl").chmod(0o755)
        apps = {"items": [
            {"metadata": {"name": "omega-desa"}, "spec": {"source": {
                "repoURL": "https://github.com/dueno/omega.git", "targetRevision": "desa"}}},
            {"metadata": {"name": "omega-system"}, "spec": {"source": {
                "repoURL": "https://github.com/dueno/omega.git", "targetRevision": "main"}}},
            {"metadata": {"name": "ajena"}, "spec": {"sources": [
                {"repoURL": "https://github.com/otro/charts.git", "targetRevision": "desa"}]}},
        ]}
        (self.tmp / "apps.json").write_text(json.dumps(apps))
        self.log = self.tmp / "log"
        self.env = {**os.environ, "PATH": f"{binario}:{os.environ['PATH']}", "LOG": str(self.log),
                    "APPS": str(self.tmp / "apps.json"), "SHA": git(self.repo, "rev-parse", "HEAD"), "ESPERA_S": "5"}

    def correr(self):
        return subprocess.run(["bash", "ops/omega/actualizar-servidor.sh"], cwd=self.repo, env=self.env,
                              capture_output=True, text=True)

    def test_sincroniza_solo_las_apps_de_la_rama(self):
        r = self.correr()
        self.assertEqual(r.returncode, 0, r.stderr)
        log = self.log.read_text()
        self.assertIn("annotate application omega-desa argocd.argoproj.io/refresh=hard", log)
        self.assertIn("patch application omega-desa", log)
        self.assertNotIn("omega-system ", log.replace("-n omega-system-desa", ""))
        self.assertNotIn("ajena", log)
        self.assertIn("rollout status deployment/omega-core", log)

    def test_commit_sin_subir_no_despliega(self):
        (self.repo / "nuevo").write_text("x")
        git(self.repo, "add", "nuevo")
        git(self.repo, "commit", "-qm", "local")
        r = self.correr()
        self.assertEqual(r.returncode, 2)
        self.assertIn("no están en origin/desa", r.stderr)
        self.assertFalse(self.log.exists() and "patch" in self.log.read_text())

    def test_otra_rama_no_despliega(self):
        git(self.repo, "switch", "-qc", "tema")
        r = self.correr()
        self.assertEqual(r.returncode, 2)
        self.assertIn("solo main (prod) o desa", r.stderr)


if __name__ == "__main__":
    unittest.main()
