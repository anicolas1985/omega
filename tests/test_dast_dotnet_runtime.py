import base64
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from tests.test_dast_correr import correr

dotnet = correr.dotnet_dast


class DastDotnetRuntime(unittest.TestCase):
    def test_unique_web_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Web.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk.Web"/>')
            (repo / "Lib.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk"/>')
            self.assertEqual(dotnet.web_project(repo), Path("Web.csproj"))
            (repo / "Other.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk.Web"/>')
            self.assertIsNone(dotnet.web_project(repo))

    def test_downloads_only_fixed_package_and_checks_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            raw = b"synthetic-nupkg"
            content_hash = base64.b64encode(hashlib.sha512(raw).digest()).decode()
            lock = repo / "packages.lock.json"
            lock.write_text(json.dumps({"dependencies": {"net9.0": {
                "Demo.Package": {"type": "Direct", "resolved": "1.2.3", "contentHash": content_hash}
            }}}))
            with patch.object(dotnet.urllib.request, "build_opener") as opener:
                opener.return_value.open.return_value = io.BytesIO(raw)
                dotnet.download_feed(repo, repo / "feed")
                self.assertEqual((repo / "feed/demo.package.1.2.3.nupkg").read_bytes(), raw)
                self.assertEqual(opener.return_value.open.call_args.args[0],
                                 "https://api.nuget.org/v3-flatcontainer/demo.package/1.2.3/demo.package.1.2.3.nupkg")
                opener.return_value.open.return_value = io.BytesIO(b"corrupt")
                with self.assertRaisesRegex(ValueError, "hash"):
                    dotnet.download_feed(repo, repo / "feed")

    def test_rejects_malformed_package_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "packages.lock.json").write_text(json.dumps({"dependencies": {"net9.0": {
                "../bad": {"type": "Direct", "resolved": "1.2.3",
                           "contentHash": base64.b64encode(b"x" * 64).decode()}
            }}}))
            with self.assertRaises(ValueError):
                dotnet.locked_packages(repo)

    def test_dependency_stage_never_runs_msbuild(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, deps = Path(tmp) / "repo", Path(tmp) / "deps"
            repo.mkdir()
            (repo / "Web.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk.Web"/>')
            with patch.object(correr, "REPO", repo), patch.object(correr, "DEPS", deps), \
                 patch.object(correr, "ESTADO_DEPS", deps / "estado.json"), \
                 patch.object(correr.subprocess, "run") as run:
                self.assertEqual(correr.instalar_dependencias(), 0)
                run.assert_not_called()
            self.assertEqual(json.loads((deps / "estado.json").read_text()), {
                "estado": "instalado", "gestor": "nuget"})
            self.assertTrue((deps / "nuget-feed").is_dir())

    def test_fixture_detects_web_stack_and_route(self):
        from tests.test_dast_correr import sarif, resultado
        repo = Path(__file__).resolve().parent / "fixtures_dast_dotnet"
        plan, stack = correr.plan_desde_repo(repo, sarif(
            resultado("omega-csharp-flujo-xss", "EcoController.cs", 7)))
        self.assertEqual(stack, "dotnet")
        self.assertTrue(plan["hallazgos"][0]["ruta"].startswith("/eco?q="))
