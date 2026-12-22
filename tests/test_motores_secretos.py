import importlib.util
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from omega import engines, extended

RAIZ = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("omega_additional_runner", RAIZ / "motores/adicionales/run.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class MotoresSecretos(unittest.TestCase):
    def test_catalogo_y_contratos(self):
        for name in ("gitleaks", "trufflehog"):
            with self.subTest(engine=name):
                self.assertEqual(extended.CATALOG[name][1], "Secretos")
                self.assertEqual(engines.CONTRACTS[name]["command"], ["/opt/omega-scan", name])
                self.assertEqual(runner.GROUPS[name], "secretos")

    def test_gitleaks_normaliza_sin_campos_secretos(self):
        canario = "CANARY_SECRET_DO_NOT_PERSIST"
        finding = runner.normalizar_gitleaks({"RuleID": "generic-api-key", "File": "src/config.py",
                                                "StartLine": 17, "Secret": canario, "Match": canario,
                                                "Description": canario})
        self.assertEqual(finding["path"], "src/config.py")
        self.assertEqual(finding["line"], 17)
        self.assertNotIn(canario, json.dumps(finding))

    def test_trufflehog_normaliza_sin_datos_de_credencial(self):
        canario = "CANARY_SECRET_DO_NOT_PERSIST"
        finding = runner.normalizar_trufflehog({
            "DetectorName": "AWS", "Raw": canario, "RawV2": canario, "Redacted": canario,
            "SourceMetadata": {"Data": {"Filesystem": {"file": "/repo/src/config.py", "line": 9}}},
        })
        self.assertEqual(finding["path"], "src/config.py")
        self.assertEqual(finding["line"], 9)
        self.assertNotIn(canario, json.dumps(finding))

    def test_normalizadores_descartan_rutas_fuera_del_repositorio(self):
        self.assertIsNone(runner.normalizar_gitleaks({"File": "../../secreto", "StartLine": 1}))
        self.assertIsNone(runner.normalizar_trufflehog({
            "SourceMetadata": {"Data": {"Filesystem": {"file": "/repo/../../etc/passwd", "line": 2}}}
        }))
        self.assertIsNone(runner.normalizar_trufflehog({
            "SourceMetadata": {"Data": {"Filesystem": {"file": "/etc/passwd", "line": 2}}}
        }))

    def _binario_falso(self, base, engine, script):
        binario = Path(base) / "bin" / engine / engine
        binario.parent.mkdir(parents=True)
        binario.write_text("#!/bin/sh\n" + script)
        binario.chmod(binario.stat().st_mode | stat.S_IXUSR)
        return binario

    def _correr(self, engine, script):
        with tempfile.TemporaryDirectory() as base:
            self._binario_falso(base, engine, script)
            original, runner.BINARIOS = runner.BINARIOS, Path(base) / "bin"
            try:
                trabajo = Path(base) / "trabajo"
                trabajo.mkdir()
                os.environ["ARGS_FALSOS"] = str(Path(base) / "args")
                return runner.correr_motor_secretos(engine, trabajo), (Path(base) / "args").read_text().split()
            finally:
                runner.BINARIOS = original
                os.environ.pop("ARGS_FALSOS")

    def test_gitleaks_ignora_la_configuracion_del_repositorio_escaneado(self):
        # Escribe un hallazgo en el reporte indicado por --report-path y sale con 1 (hay fugas).
        script = ('echo "$@" > "$ARGS_FALSOS"\nwhile [ "$1" != --report-path ]; do shift; done\n'
                  'echo \'[{"RuleID":"aws","File":"a.py","StartLine":3,"Secret":"X"}]\' > "$2"\nexit 1\n')
        resultado, args = self._correr("gitleaks", script)
        self.assertIn("--ignore-gitleaks-allow", args)
        config = Path(args[args.index("--config") + 1])
        self.assertNotEqual(config.parent, Path("/repo"))
        self.assertNotEqual(args[args.index("--gitleaks-ignore-path") + 1], "/repo")
        self.assertEqual([(f["path"], f["line"]) for f in resultado["findings"]], [("a.py", 3)])
        self.assertFalse(resultado["truncated"])

    def test_gitleaks_recorre_el_historial_cuando_la_fuente_trae_git(self):
        # Modo dir: hallazgo actual. Modo git: hallazgo en un commit viejo, con la carpeta raíz del ZIP como prefijo.
        commit = "a" * 40
        script = ('echo "$@" >> "$ARGS_FALSOS"\nmodo="$1"\nwhile [ "$1" != --report-path ]; do shift; done\n'
                  'if [ "$modo" = git ]; then echo \'[{"RuleID":"aws","File":"viejo.py","StartLine":2,'
                  '"Commit":"' + commit + '","Secret":"CANARIO"}]\' > "$2"; '
                  'else echo \'[{"RuleID":"aws","File":"a.py","StartLine":3}]\' > "$2"; fi\nexit 1\n')
        with tempfile.TemporaryDirectory() as repo, tempfile.TemporaryDirectory() as salida:
            git = Path(repo) / "proyecto-main" / ".git"
            (git / "objects").mkdir(parents=True)
            (git / "refs").mkdir()
            (git / "config").write_text("[core]\n\tfsmonitor = hostil\n")
            original, runner.REPO = runner.REPO, Path(repo)
            original_salida, runner.SALIDA = runner.SALIDA, Path(salida)
            try:
                resultado, args = self._correr("gitleaks", script)
            finally:
                runner.REPO, runner.SALIDA = original, original_salida
            self.assertEqual(list(Path(salida).iterdir()), [])
        self.assertEqual(resultado["history"], "completo")
        self.assertIn("--log-opts=--all", args)
        self.assertNotIn(str(git.parent), args)
        self.assertEqual([(f["path"], f.get("commit")) for f in resultado["findings"]],
                         [("a.py", None), ("proyecto-main/viejo.py", commit)])
        self.assertNotIn("CANARIO", json.dumps(resultado))

    def test_gitleaks_sin_git_informa_el_historial_ausente(self):
        script = ('while [ "$1" != --report-path ]; do shift; done\necho "[]" > "$2"\n'
                  'echo x > "$ARGS_FALSOS"\nexit 0\n')
        with tempfile.TemporaryDirectory() as repo:
            original, runner.REPO = runner.REPO, Path(repo)
            try:
                resultado, _ = self._correr("gitleaks", script)
            finally:
                runner.REPO = original
        self.assertEqual(resultado["history"], "sin_git")

    def test_codigo_de_salida_inesperado_es_error(self):
        script = 'echo "$@" > "$ARGS_FALSOS"\nexit 2\n'
        with self.assertRaises(RuntimeError):
            self._correr("gitleaks", script)

    def test_publicacion_fija_imagenes_oficiales_por_digest(self):
        from motores.adicionales.publicar import OFFICIAL
        for name, repo in (("gitleaks", "ghcr.io/gitleaks/gitleaks"),
                           ("trufflehog", "ghcr.io/trufflesecurity/trufflehog")):
            self.assertRegex(OFFICIAL[name], r"^" + repo + r"@sha256:[a-f0-9]{64}$")
        dockerfile = (RAIZ / "motores/adicionales/Dockerfile.secretos").read_text()
        self.assertIn("FROM ${SCANNER_IMAGE} AS scanner", dockerfile)
        self.assertIn("COPY --from=scanner", dockerfile)

    def test_motores_ligeros_fijan_imagenes_oficiales(self):
        from motores.adicionales.publicar import OFFICIAL, SCANNER_BINARIES
        for name in ("grype", "osv", "zizmor", "checkov"):
            self.assertRegex(OFFICIAL[name], r"@sha256:[a-f0-9]{64}$")
        dockerfile = (RAIZ / "motores/adicionales/Dockerfile.scanner").read_text()
        self.assertEqual(set(SCANNER_BINARIES), {"grype", "osv", "zizmor"})
        self.assertIn("COPY --from=scanner", dockerfile)
        self.assertIn("COPY --from=adapter /opt/secops/app/escaner", dockerfile)
        self.assertIn("COPY --from=adapter /opt/secops/app/tareas/bases_osv.py", dockerfile)

    def test_admision_permite_ambos_motores_en_sus_recetas_fijas(self):
        policy = (RAIZ / "infra/k8s/omega-exec/job-admission.yaml").read_text()
        for name in ("gitleaks", "trufflehog"):
            with self.subTest(engine=name):
                self.assertGreaterEqual(policy.count(name), 5)
                self.assertIn("/opt/omega-scan", policy)


if __name__ == "__main__":
    unittest.main()


class HistorialEnElAnalisis(unittest.TestCase):
    def setUp(self):
        from omega import data
        self.data = data
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()

    def tearDown(self):
        self.data.ROOT = self.original
        self.temp.cleanup()

    def analizar(self, artifact):
        from omega import analisis
        eid = self.data.create("demo", "normal", checks=["gitleaks"])
        self.data.store_result(eid, "gitleaks", json.dumps({"engine": "gitleaks", "schema": 1, **artifact}).encode())
        return analisis.analyze(eid, enrich=False)

    def test_mismo_lugar_en_commits_distintos_son_hallazgos_distintos(self):
        base = {"rule": "gitleaks/aws", "message": "m", "severity": "media", "path": "a.py", "line": 3}
        result = self.analizar({"history": "completo", "truncated": False, "findings": [
            base, {**base, "commit": "a" * 40}, {**base, "commit": "b" * 40}]})
        self.assertEqual(len(result["findings"]), 3)
        self.assertFalse(any("sin historial" in l for l in result["limitations"]))

    def test_sin_git_queda_en_las_limitaciones(self):
        result = self.analizar({"history": "sin_git", "findings": []})
        self.assertTrue(any("la fuente no incluye la carpeta .git" in l for l in result["limitations"]))
