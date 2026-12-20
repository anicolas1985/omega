"""Etapa de dependencias de DAST: instala npm fijado en /deps y deja el estado para el scan."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "motores" / "dast"))
sys.path.insert(0, str(RAIZ / "motores" / "adicionales"))  # openapi.py, que la imagen DAST copia junto a correr.py
sys.path.insert(0, str(RAIZ / "ops" / "dast"))
sys.path.insert(0, str(RAIZ))
import correr  # noqa: E402


class InstalarDependencias(unittest.TestCase):
    def preparar(self, archivos):
        tmp = Path(tempfile.mkdtemp())
        repo, deps = tmp / "repo", tmp / "deps"
        repo.mkdir()
        for nombre, texto in archivos.items():
            (repo / nombre).write_text(texto, encoding="utf-8")
        patches = [patch.object(correr, "REPO", repo), patch.object(correr, "DEPS", deps),
                   patch.object(correr, "ESTADO_DEPS", deps / "estado.json")]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return repo, deps

    def test_sin_lockfile_no_instala_y_documenta(self):
        _, deps = self.preparar({"package.json": "{}"})
        with patch.object(correr.subprocess, "run") as run:
            self.assertEqual(correr.instalar_dependencias(), 0)
        run.assert_not_called()
        estado = json.loads((deps / "estado.json").read_text(encoding="utf-8"))
        self.assertEqual(estado["estado"], "sin_plan")
        self.assertIn("package-lock.json", estado["motivo"])

    def test_npm_con_lockfile_instala_con_scripts_desactivados(self):
        _, deps = self.preparar({"package.json": "{}", "package-lock.json": "{}"})
        ok = type("R", (), {"returncode": 0, "stderr": ""})()
        with patch.object(correr.subprocess, "run", return_value=ok) as run:
            self.assertEqual(correr.instalar_dependencias(), 0)
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[:3], ["npm", "ci", "--ignore-scripts"])
        self.assertEqual(run.call_args.kwargs["cwd"], deps)
        self.assertTrue((deps / "package-lock.json").is_file())
        self.assertEqual(json.loads((deps / "estado.json").read_text())["estado"], "instalado")

    def test_npm_fallido_queda_registrado_con_el_error(self):
        _, deps = self.preparar({"package.json": "{}", "package-lock.json": "{}"})
        fallo = type("R", (), {"returncode": 1, "stderr": "ERR! 404 no existe"})()
        with patch.object(correr.subprocess, "run", return_value=fallo):
            self.assertEqual(correr.instalar_dependencias(), 0)
        estado = json.loads((deps / "estado.json").read_text(encoding="utf-8"))
        self.assertEqual(estado["estado"], "fallido")
        self.assertIn("404", estado["motivo"])

    def test_pip_aun_no_soportado_se_declara_sin_plan(self):
        _, deps = self.preparar({"requirements.txt": "flask==3.0.0\n"})
        with patch.object(correr.subprocess, "run") as run:
            correr.instalar_dependencias()
        run.assert_not_called()
        estado = json.loads((deps / "estado.json").read_text(encoding="utf-8"))
        self.assertEqual(estado["estado"], "sin_plan")
        self.assertIn("pip", estado["motivo"])


class Documento(unittest.TestCase):
    def test_motivo_general_aplica_a_los_hallazgos_con_plan(self):
        plan = {"hallazgos": [{"hallazgo": "h1", "archivo": "a.js", "linea": 3}], "sin_plan": []}
        doc = correr.documento_sin_app(plan, "dependencias no instaladas: ERR! 404")
        self.assertEqual(doc["resultados"][0]["estado"], "no_probado")
        self.assertEqual(doc["resultados"][0]["motivo"], "dependencias no instaladas: ERR! 404")


if __name__ == "__main__":
    unittest.main()
