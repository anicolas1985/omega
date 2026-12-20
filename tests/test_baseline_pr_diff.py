"""Pruebas de comparación contra rama base (baseline) y bloqueo solo por hallazgos nuevos en CI."""
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from omega import auth, catalog, data, excepciones, inteligencia, reporting


def _trivy(*vulns):
    return json.dumps({"SchemaVersion": 2, "Results": [{"Target": "package-lock.json", "Vulnerabilities": [
        {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": "1.0", "FixedVersion": "2.0",
         "Severity": sev, "Title": "t", "PrimaryURL": "https://avd.aquasec.com/nvd/" + cve.lower()}
        for cve, pkg, sev in vulns]}]}).encode()


def _guardar_trivy(eid: str, *vulns) -> None:
    data.store_result(eid, "cdxgen", json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}).encode())
    data.store_result(eid, "trivy", _trivy(*vulns))
    data.set_state(eid, "succeeded", "")
def _cargar_omega_ci():
    path = Path(__file__).resolve().parents[1] / "ops/omega/omega-ci.py"
    spec = importlib.util.spec_from_file_location("omega_ci", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class BaselinePrDiffTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()
        inteligencia.initialize()
        auth.BOOTSTRAP_FILE = Path(self.temp.name) / "sin-alta"
        auth.initialize()
        inteligencia.set_enabled("admin", False)
        inst = catalog.add("institution", "Inst")
        prod = catalog.add("product", "Prod", inst["id"])
        comp = catalog.add("component", "Comp", prod["id"])
        self.repo = catalog.add("repository", "repo", comp["id"])["id"]

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def test_baseline_branch_mantiene_hallazgos_nuevos_entre_commits_de_pr(self):
        base = data.create("demo", "normal", repository_id=self.repo, branch="desa")
        data.store_result(base, "trivy", _trivy(("CVE-2023-0001", "a", "HIGH")))
        data.set_state(base, "succeeded", "")

        pr_1 = data.create("demo", "normal", repository_id=self.repo, branch="feat/x")
        data.store_result(pr_1, "trivy", _trivy(("CVE-2023-0001", "a", "HIGH"), ("CVE-2023-0002", "b", "HIGH")))
        data.set_state(pr_1, "succeeded", "")

        pr_2 = data.create("demo", "normal", repository_id=self.repo, branch="feat/x")
        data.store_result(pr_2, "trivy", _trivy(("CVE-2023-0001", "a", "HIGH"), ("CVE-2023-0002", "b", "HIGH")))
        data.set_state(pr_2, "succeeded", "")

        sin_base = reporting.analyze(pr_2)
        self.assertTrue(sin_base["previous_evaluation"])
        self.assertEqual(sin_base["new_findings"], 0)

        con_base = reporting.analyze(pr_2, baseline_branch="desa")
        self.assertTrue(con_base["previous_evaluation"])
        self.assertEqual(con_base["new_findings"], 1)
        nuevos = [f["cve"] for f in con_base["findings"] if f["nuevo"]]
        self.assertEqual(nuevos, ["CVE-2023-0002"])

        inexistente = reporting.analyze(pr_2, baseline_branch="rama-inexistente")
        self.assertFalse(inexistente["previous_evaluation"])
        self.assertEqual(inexistente["new_findings"], 0)

    def test_gate_only_new_ignora_deuda_historica_y_excepciones(self):
        omega_ci = _cargar_omega_ci()
        base = data.create("demo", "normal", motors=["trivy"], repository_id=self.repo, branch="desa")
        _guardar_trivy(base, ("CVE-2023-0001", "a", "CRITICAL"))

        pr_sin_nuevos = data.create("demo", "normal", motors=["trivy"], repository_id=self.repo, branch="feat/x")
        _guardar_trivy(pr_sin_nuevos, ("CVE-2023-0001", "a", "CRITICAL"))
        rep_sin_nuevos = reporting.analyze(pr_sin_nuevos, baseline_branch="desa")
        self.assertEqual(omega_ci.gate(rep_sin_nuevos, "alta", only_new=False), 2)
        self.assertEqual(omega_ci.gate(rep_sin_nuevos, "alta", only_new=True), 0)

        pr_con_nuevo = data.create("demo", "normal", motors=["trivy"], repository_id=self.repo, branch="feat/x")
        _guardar_trivy(pr_con_nuevo, ("CVE-2023-0001", "a", "CRITICAL"), ("CVE-2023-0002", "b", "HIGH"))
        rep_con_nuevo = reporting.analyze(pr_con_nuevo, baseline_branch="desa")
        self.assertEqual(omega_ci.gate(rep_con_nuevo, "alta", only_new=True), 2)

        nuevo = next(f for f in rep_con_nuevo["findings"] if f["nuevo"])
        sol = excepciones.solicitar("analista", "analista", self.repo, nuevo, "Falso positivo validado", 30)
        excepciones.aprobar("revisor", "revisor", sol["id"])
        rep_excepcionado = reporting.analyze(pr_con_nuevo, baseline_branch="desa")
        self.assertEqual(omega_ci.gate(rep_excepcionado, "alta", only_new=True), 0)

    def test_gate_only_new_sin_baseline_evalua_todo(self):
        omega_ci = _cargar_omega_ci()
        primera = data.create("demo", "normal", motors=["trivy"], repository_id=self.repo, branch="feat/x")
        _guardar_trivy(primera, ("CVE-2023-0002", "b", "HIGH"))
        rep = reporting.analyze(primera, baseline_branch="desa")
        self.assertFalse(rep["previous_evaluation"])
        self.assertEqual(omega_ci.gate(rep, "alta", only_new=True), 2)

    def test_reintento_del_mismo_pr_no_hace_pasar_su_propio_hallazgo(self):
        """Repetir el job de un PR no puede tomar al primer intento como base: la base es la rama indicada."""
        omega_ci = _cargar_omega_ci()
        base = data.create("demo", "normal", motors=["trivy"], repository_id=self.repo, branch="desa")
        _guardar_trivy(base, ("CVE-2023-0001", "a", "HIGH"))
        intentos = []
        for _ in range(2):
            eid = data.create("demo", "normal", motors=["trivy"], repository_id=self.repo, branch="feat/x")
            _guardar_trivy(eid, ("CVE-2023-0001", "a", "HIGH"), ("CVE-2023-0002", "b", "HIGH"))
            intentos.append(eid)
        reintento = reporting.analyze(intentos[1], baseline_branch="desa")
        self.assertEqual(reintento["new_findings"], 1)
        self.assertEqual(omega_ci.gate(reintento, "alta", only_new=True), 2)
        # Sin rama base la comparación cae en el primer intento: por eso el CLI no lo permite.
        self.assertEqual(reporting.analyze(intentos[1])["new_findings"], 0)

    def test_sin_rama_base_la_anterior_sale_de_la_misma_rama(self):
        otra = data.create("demo", "normal", motors=["trivy"], repository_id=self.repo, branch="otra/rama")
        _guardar_trivy(otra, ("CVE-2023-0002", "b", "HIGH"))
        pr = data.create("demo", "normal", motors=["trivy"], repository_id=self.repo, branch="feat/x")
        _guardar_trivy(pr, ("CVE-2023-0002", "b", "HIGH"))
        rep = reporting.analyze(pr)
        self.assertFalse(rep["previous_evaluation"])
        self.assertEqual(rep["new_findings"], 0)

    def test_la_base_debe_ser_una_evaluacion_succeeded(self):
        parcial = data.create("demo", "normal", motors=["trivy"], repository_id=self.repo, branch="desa")
        data.store_result(parcial, "trivy", _trivy(("CVE-2023-0001", "a", "HIGH")))
        data.set_state(parcial, "partial", "")
        pr = data.create("demo", "normal", motors=["trivy"], repository_id=self.repo, branch="feat/x")
        _guardar_trivy(pr, ("CVE-2023-0001", "a", "HIGH"))
        rep = reporting.analyze(pr, baseline_branch="desa")
        self.assertFalse(rep["previous_evaluation"])
        with data.connect() as con:
            con.execute("UPDATE evaluations SET state='succeeded' WHERE id=?", (parcial,))
        self.assertTrue(reporting.analyze(pr, baseline_branch="desa")["previous_evaluation"])

    def test_cli_only_new_exige_baseline_branch(self):
        import os
        script = Path(__file__).resolve().parents[1] / "ops/omega/omega-ci.py"
        res = subprocess.run(
            [sys.executable, str(script), "--resume", "ev-" + "0" * 20, "--only-new", "--fail-on", "alta"],
            env={**os.environ, "OMEGA_URL": "http://127.0.0.1:9", "OMEGA_USER": "x", "OMEGA_PASSWORD": "x"},
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertIn("--only-new exige --baseline-branch", res.stderr)
        self.assertEqual(res.stdout, "")

    def test_omega_ci_cli_baseline_branch_y_only_new_end_to_end(self):
        import os
        import threading
        from http.server import ThreadingHTTPServer
        from auth_apoyo import aceptar_clave_inicial
        from omega import api, informes_guardados
        from tests.test_identidad_informes import Client

        informes_guardados.initialize()
        server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            with data.connect() as con:
                con.execute("DELETE FROM users")
            secret = Path(self.temp.name) / "admin-pw"
            secret.write_text("Clave-Admin-Prueba-2026!\n")
            old_bs = auth.BOOTSTRAP_FILE
            auth.BOOTSTRAP_FILE = secret
            auth.initialize()
            auth.BOOTSTRAP_FILE = old_bs
            aceptar_clave_inicial()

            client = Client(base_url)
            status, _ = client.login("admin", "Clave-Admin-Prueba-2026!")
            self.assertEqual(status, 200)

            base = data.create("demo", "normal", motors=["trivy"], repository_id=self.repo, branch="desa")
            _guardar_trivy(base, ("CVE-2023-0001", "a", "CRITICAL"))

            pr = data.create("demo", "normal", motors=["trivy"], repository_id=self.repo, branch="feat/pr")
            _guardar_trivy(pr, ("CVE-2023-0001", "a", "CRITICAL"))

            status, body = client.call("GET", f"/api/evaluations/{pr}/normalized?baseline_branch=desa")
            self.assertEqual(status, 200, body)
            self.assertEqual(body["new_findings"], 0)
            self.assertEqual(client.call("GET", f"/api/evaluations/{pr}/normalized?baseline_branch=bad%00branch")[0], 400)

            script = Path(__file__).resolve().parents[1] / "ops/omega/omega-ci.py"
            res = subprocess.run(
                [sys.executable, str(script), "--resume", pr, "--baseline-branch", "desa", "--only-new", "--fail-on", "alta", "--timeout", "10"],
                env={**os.environ, "OMEGA_URL": base_url, "OMEGA_USER": "admin",
                     "OMEGA_PASSWORD": "Clave-Admin-Prueba-2026!"},
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            out = json.loads(res.stdout)
            self.assertEqual(out["exit_code"], 0)
            self.assertEqual(out["new_findings"], 0)
            self.assertTrue(out["previous_evaluation"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
