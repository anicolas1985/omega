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
            (current / "trivy").mkdir()
            self.assertEqual(mount("trivy-image", current), [
                "--mount", f"type=bind,src={current.resolve()}/trivy,dst=/opt/trivy-cache,readonly"])

    def test_trivy_image_analiza_un_docker_save_de_imagen_fijada(self):
        import runpy
        import tempfile
        from unittest import mock
        modulo = runpy.run_path(str(ROOT / "ops/omega/verify-engine.py"))
        self.assertRegex(modulo["IMAGEN_PRUEBA"], r"@sha256:[a-f0-9]{64}$")
        def docker(args, **_):
            if args[1] == "save":
                Path(args[3]).write_bytes(b"tar")
        with tempfile.TemporaryDirectory() as work, mock.patch("subprocess.run", side_effect=docker) as run:
            repo = modulo["fuente"]("trivy-image", Path(work))
            self.assertEqual(run.call_args_list[-1].args[0][:4], ["docker", "save", "--output", str(repo / "omega-imagen.tar")])
        self.assertEqual(modulo["fuente"]("grype", Path(work)), (ROOT / "prueba/repo-demo").resolve())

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
            (root / "kubectl").write_text("""#!/usr/bin/env bash
set -eu
case "$*" in
  '-n omega-exec-desa get pvc omega-bases-offline '*) echo "${DESTINO:-Bound/omega-bases-offline-desa}";;
  '-n omega-system-desa create configmap omega-lote-offline '*) echo "$6";;
  '-n omega-system-desa apply -f -') cat > "$TEST_ROOT/reportado";;
  *) exit 2;;
esac
""")
            (root / "kubectl").chmod(0o755)
            script = (ROOT / "ops/omega/actualizar-bases.sh").read_text()
            script = script.replace("root=/var/lib/omega/bases", 'root="$TEST_ROOT"')
            env = dict(os.environ, OMEGA_REGISTRY="omega-registry.invalid/omega",
                       PATH=work + ":" + os.environ["PATH"], TEST_ROOT=work)
            args = ["bash", "-c", script, str(ROOT / "ops/omega/actualizar-bases.sh")]
            subprocess.run(args, env=env, check=True, capture_output=True)
            lote = (root / "current").resolve(strict=True)
            self.assertTrue((lote / "SHA256SUMS").is_file())
            registro = root / "reportado"
            self.assertFalse(registro.exists())
            comando = args + ["--informar"]
            error = subprocess.run(comando, env=dict(env, DESTINO="Bound/otro"), capture_output=True)
            self.assertNotEqual(error.returncode, 0)
            self.assertFalse(registro.exists())
            subprocess.run(comando, env=env, check=True, capture_output=True)
            from datetime import datetime
            fecha = datetime.strptime(lote.name.split("-")[1], "%Y%m%dT%H%M%SZ")
            self.assertEqual(registro.read_text().strip(), "--from-literal=fecha=" + fecha.isoformat() + "Z")
            result = subprocess.run(args, env=dict(env, FAIL_OSV="1"), capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((root / "current").resolve(strict=True), lote)
            registro.write_text("")
            subprocess.run(args, env=env, check=True, capture_output=True)
            self.assertNotEqual((root / "current").resolve(strict=True), lote)
            self.assertRegex(registro.read_text(), r"^--from-literal=fecha=20")

    def test_fecha_del_lote_montado(self):
        from datetime import datetime, timezone
        import tempfile
        from omega.api import lote_offline

        ahora = datetime(2026, 12, 19, 1, 20, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as work:
            fecha = Path(work) / "fecha"
            self.assertIsNone(lote_offline(fecha, ahora))
            for valor in ("", "2026-12-50T00:00:00Z", "2026-12-20T00:00:00Z", "sin lote", "x"*300):
                fecha.write_text(valor)
                self.assertIsNone(lote_offline(fecha, ahora))
            fecha.write_text("2026-12-18T00:00:00Z")
            self.assertEqual(lote_offline(fecha, ahora),
                             {"fecha": "2026-12-18T00:00:00Z", "edad_minutos": 1520})
