"""Motor dotnet (csharp, especificación v1 §7): normalización, skipped sin proyectos y etapa de dependencias."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from omega import kube

RAIZ = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("dotnet_motor", RAIZ / "motores/adicionales/dotnet.py")
dotnet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dotnet)

CRUDO = {"projects": [{"path": "src/App.csproj", "frameworks": [{"framework": "net9.0", "topLevelPackages": [
    {"id": "Newtonsoft.Json", "resolvedVersion": "12.0.1", "vulnerabilities": [
        {"severity": "High", "advisoryurl": "https://github.com/advisories/GHSA-5crp-9r3c-p9vr"}]}]}]}], "errors": []}


class DotnetTest(unittest.TestCase):
    def test_normaliza_avisos(self):
        [h] = dotnet.normalizar(CRUDO)
        self.assertEqual((h["rule"], h["severity"], h["package"], h["installed"], h["cve"], h["path"]),
                         ("GHSA-5crp-9r3c-p9vr", "alta", "Newtonsoft.Json", "12.0.1", "GHSA-5crp-9r3c-p9vr", "src/App.csproj"))

    def test_sin_proyectos_queda_skipped_y_con_errores_falla(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, deps = Path(tmp) / "repo", Path(tmp) / "deps"
            repo.mkdir(); deps.mkdir()
            self.assertEqual(dotnet.scan(repo, deps)["skipped"], dotnet.SIN_PROYECTOS)
            (repo / "App.csproj").write_text("<Project/>")
            (deps / "dotnet-raw.json").write_text(json.dumps({**CRUDO, "errors": ["App.csproj: no se pudo restaurar"]}))
            with self.assertRaises(RuntimeError):
                dotnet.scan(repo, deps)

    def test_copia_solo_archivos_de_restauracion(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, destino = Path(tmp) / "repo", Path(tmp) / "src"
            (repo / "src").mkdir(parents=True)
            (repo / "src/App.csproj").write_text("<Project/>")
            (repo / "src/Program.cs").write_text("class P {}")
            (repo / "nuget.config").write_text("<configuration/>")
            (repo / "Directory.Build.props").write_text("<Project/>")
            dotnet.copiar_proyectos(repo, destino)
            copiados = sorted(str(p.relative_to(destino)) for p in destino.rglob("*") if p.is_file())
        self.assertEqual(copiados, ["Directory.Build.props", "src/App.csproj"])

    def test_job_de_dependencias(self):
        job = kube.job_spec("ev-" + "a" * 20, "dotnet", "deps", "img", "backend")
        c = job["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(c["command"], ["/opt/omega-scan", "dotnet", "deps"])
        self.assertEqual(job["metadata"]["labels"]["omega-role"], "dependencias")
        with self.assertRaises(ValueError):
            kube.job_spec("ev-" + "a" * 20, "grype", "deps", "img", "backend")


if __name__ == "__main__":
    unittest.main()
