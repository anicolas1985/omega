"""Regression tests for GitOps promotion with synthetic Git and Docker fixtures."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from omega import config

SCRIPT = Path(__file__).resolve().parents[1] / "ops/omega/validar-digest-gitops.sh"
REGISTRY = config.REGISTRY
PREFIX = REGISTRY + "/omega-backend@sha256:"


class GitOpsPromotionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"])
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        (self.repo / "Dockerfile").write_text("FROM scratch\n")
        (self.repo / "omega").mkdir()
        (self.repo / "omega/example.py").write_text("VERSION = 1\n")
        self.manifest = self.repo / "infra/k8s/omega-system/deployment.yaml"
        self.manifest.parent.mkdir(parents=True)
        self.policy = self.repo / "infra/k8s/omega-exec/job-admission.yaml"
        self.policy.parent.mkdir(parents=True)
        self.policy.write_text(f'variables:\n- name: registry\n  expression: "\'{REGISTRY}\'"\n')
        (self.policy.parent / "bases-admission.yaml").write_text(self.policy.read_text())
        self.set_digest("a" * 64)
        self.commit("source")
        self.env["FIXTURE_REVISION"] = self.git("rev-parse", "HEAD").stdout.strip()
        self.env["GITHUB_REPOSITORY"] = "org-ejemplo/omega"
        self.env["FIXTURE_SOURCE"] = "https://github.com/org-ejemplo/omega"
        docker = self.bin / "docker"
        docker.write_text("""#!/bin/sh
case "$1:$2" in
  pull:*) [ -z "$FIXTURE_PULL_FALLA" ] || exit 1; exit 0 ;;
  image:inspect)
    case "$4" in
      *revision*) printf '%s\\n' "$FIXTURE_REVISION" ;;
      *source*) printf '%s\\n' "$FIXTURE_SOURCE" ;;
      *) exit 2 ;;
    esac ;;
  *) exit 2 ;;
esac
""")
        docker.chmod(0o700)

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, env=self.env,
                              text=True, capture_output=True, check=True)

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-qm", message)

    def set_digest(self, digest):
        ref = PREFIX + digest
        self.manifest.write_text(f"image: {ref}\nimage: {ref}\nvalue: {ref}\n" + self.registros(REGISTRY))

    @staticmethod
    def registros(registro):
        return "".join(f"- name: OMEGA_REGISTRY\n  value: {registro}\n" for _ in range(2))

    def verify(self):
        return subprocess.run(["bash", str(SCRIPT), "verificar"], cwd=self.repo,
                              env=self.env, text=True, capture_output=True)

    def test_registro_de_env_distinto_exige_promocion(self):
        self.manifest.write_text(self.manifest.read_text().replace(
            "value: " + REGISTRY + "\n", "value: ghcr.io/otra-org\n"))
        result = subprocess.run(["bash", str(SCRIPT), "verificar"], cwd=self.repo,
                                env=self.env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 3)
        self.assertIn("OMEGA_REGISTRY", result.stderr)

    def test_manifest_only_promotion(self):
        self.set_digest("b" * 64)
        self.commit("promotion")
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_source_changes_require_new_candidate(self):
        (self.repo / "omega/example.py").write_text("VERSION = 2\n")
        self.commit("source change")
        result = self.verify()
        self.assertEqual(result.returncode, 3, result.stderr)

    def test_inconsistent_digest_rejected(self):
        self.manifest.write_text(self.manifest.read_text().replace("a" * 64, "b" * 64, 1))
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotEqual(result.returncode, 3)

    def test_wrong_source_rejected(self):
        self.env["FIXTURE_SOURCE"] = "https://example.invalid/other"
        self.assertEqual(self.verify().returncode, 2)

    def test_imagen_ausente_requiere_nuevo_candidato(self):
        self.env["FIXTURE_PULL_FALLA"] = "1"
        result = self.verify()
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIn("no está en el registro", result.stderr)

    def test_unknown_revision_rejected(self):
        self.env["FIXTURE_REVISION"] = "0" * 40
        self.assertEqual(self.verify().returncode, 2)

if __name__ == "__main__":
    unittest.main()
