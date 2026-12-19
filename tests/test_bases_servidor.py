from pathlib import Path
import unittest
from unittest.mock import Mock

from omega.kube import Kubernetes, job_spec

ROOT = Path(__file__).resolve().parents[1]


class BasesServidor(unittest.TestCase):
    def test_contrato_lee_solo_la_base_correspondiente(self):
        import runpy
        import tempfile
        mount = runpy.run_path(str(ROOT / "ops/omega/verify-engine.py"))["offline_mount"]
        with tempfile.TemporaryDirectory() as work:
            current = Path(work) / "current"
            self.assertEqual(mount("grype", current), [])
            current.mkdir()
            with self.assertRaises(FileNotFoundError):
                mount("osv", current)
            (current / "grype").mkdir()
            self.assertEqual(mount("grype", current), [
                "--mount", f"type=bind,src={current.resolve()}/grype,dst=/opt/omega-offline/grype,readonly"])
            self.assertEqual(mount("gitleaks", current), [])

    def test_activacion_explicita(self):
        client = Mock()
        client.get.return_value = {"_missing": True}
        self.assertFalse(Kubernetes.offline_bases_ready(client))
        client.get.return_value = {"status": {"phase": "Pending"}}
        with self.assertRaises(RuntimeError):
            Kubernetes.offline_bases_ready(client)
        client.get.return_value = {"status": {"phase": "Bound"}}
        self.assertTrue(Kubernetes.offline_bases_ready(client))

    def test_montajes_solo_lectura_por_motor(self):
        for engine in ("trivy", "trivy-fs", "grype", "osv", "semgrep"):
            for stage in ("prepare", "scan", "collect"):
                job = job_spec("ev-" + "a"*20, engine, stage, "scanner", "backend",
                               offline_bases=True, core_url="http://10.43.17.29:8080")
                pod = job["spec"]["template"]["spec"]
                volumes = [v for v in pod["volumes"] if v["name"] == "bases"]
                mounts = [v for v in pod["containers"][0]["volumeMounts"] if v["name"] == "bases"]
                if stage != "scan" or engine == "semgrep":
                    self.assertEqual(volumes + mounts, [])
                    continue
                name = "trivy" if engine == "trivy-fs" else engine
                self.assertEqual(volumes[0]["persistentVolumeClaim"],
                                 {"claimName": "omega-bases-offline", "readOnly": True})
                self.assertEqual(mounts[0]["subPath"], "current/" + name)
                self.assertTrue(mounts[0]["readOnly"])

    def test_no_actualizar_en_build(self):
        for path in ("motores/trivy/Dockerfile.offline", ".github/workflows/omega-ci-cd.yml",
                     ".github/workflows/omega-motores-adicionales.yml", ".github/workflows/omega-bases.yml"):
            text = (ROOT / path).read_text()
            for forbidden in ("--download-db-only", "--download-java-db-only", " db update", "bases_osv.py"):
                self.assertNotIn(forbidden, text)

    def test_publicacion_atomica_con_docker_simulado(self):
        import os
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "docker").write_text("""#!/usr/bin/env bash
set -eu
for arg in "$@"; do
    if [[ "$arg" == *:/data ]]; then
        dir="${arg%:/data}"
        if [[ "$dir" == */trivy ]]; then
            mkdir -p "$dir/db" "$dir/java-db"
            for f in db/metadata.json db/trivy.db java-db/metadata.json java-db/trivy-java.db; do
                echo db > "$dir/$f"
            done
        else
            echo db > "$dir/cache"
        fi
        exit 0
    fi
done
[[ "$*" == *'--network none'* && "$*" == *':ro'* ]]
if [[ "$*" == *' sbom '* ]]; then echo '{"Results":[{"Vulnerabilities":[{}]}]}'; fi
if [[ "$*" == *' osv' && "${FAIL_OSV:-}" == 1 ]]; then exit 1; fi
""")
            (root / "docker").chmod(0o755)
            script = (ROOT / "ops/omega/actualizar-bases.sh").read_text()
            script = script.replace("root=/var/lib/omega/bases", 'root="$TEST_ROOT"')
            env = dict(os.environ, OMEGA_REGISTRY="omega-registry.invalid/omega",
                       PATH=work + ":" + os.environ["PATH"], TEST_ROOT=work)
            args = ["bash", "-c", script, str(ROOT / "ops/omega/actualizar-bases.sh")]
            subprocess.run(args, env=env, check=True, capture_output=True)
            lote = (root / "current").resolve(strict=True)
            self.assertTrue((lote / "SHA256SUMS").is_file())
            result = subprocess.run(args, env=dict(env, FAIL_OSV="1"), capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((root / "current").resolve(strict=True), lote)
