"""Priorización P0–P4 con KEV/EPSS, nivel de riesgo y hallazgos nuevos (#9)."""
import json
import tempfile
import unittest
from pathlib import Path

from omega_v2 import auth, catalog, data, inteligencia, reporting


def trivy(*vulns):
    return json.dumps({"SchemaVersion": 2, "Results": [{"Target": "package-lock.json", "Vulnerabilities": [
        {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": "1.0", "FixedVersion": fixed,
         "Severity": sev, "Title": "t", "PrimaryURL": "https://avd.aquasec.com/nvd/" + cve.lower()}
        for cve, pkg, sev, fixed in vulns]}]}).encode()


class PriorizacionTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()
        inteligencia.initialize()
        auth.BOOTSTRAP_FILE = Path(self.temp.name) / "sin-alta"
        auth.initialize()
        feed = {"catalogVersion": "2026.11.22", "vulnerabilities":
                [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "vulnerabilityName": "Log4Shell"}] +
                [{"cveID": f"CVE-2020-{1000 + i}", "dateAdded": "2020-01-01", "vulnerabilityName": "x"} for i in range(120)]}
        inteligencia.refresh_kev(force=True, fetch=lambda url, limit: json.dumps(feed).encode())
        inteligencia.refresh_epss(["CVE-2023-0001", "CVE-2023-0002"], fetch=lambda url, limit: json.dumps({"data": [
            {"cve": "CVE-2023-0001", "epss": "0.42", "percentile": "0.99", "date": "2026-11-22"},
            {"cve": "CVE-2023-0002", "epss": "0.01", "percentile": "0.30", "date": "2026-11-22"}]}).encode())

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def test_alertas_por_explotabilidad_y_origen_de_la_evidencia(self):
        from omega_v2.v3.dashboard import dashboard
        institution = catalog.add("institution", "Banco")["id"]
        product = catalog.add("product", "Pagos", institution)["id"]
        component = catalog.add("component", "Backend", product)["id"]
        repo = catalog.add("repository", "api", component)["id"]
        eid = data.create("demo", "normal", repository_id=repo, branch="release")
        data.store_result(eid, "trivy", trivy(("CVE-2021-44228", "a", "LOW", "2"),
                                              ("CVE-2023-0001", "b", "MEDIUM", "2"),
                                              ("CVE-2023-0003", "c", "CRITICAL", "2")))
        data.set_state(eid, "succeeded", "")
        with data.connect() as con:
            con.execute("UPDATE artifacts SET created=? WHERE evaluation_id=?",
                        ("2026-11-23T01:50:00+00:00", eid))
        known, predicted, unknown = dashboard({})["top"]
        self.assertTrue(known["en_kev"])
        self.assertEqual(predicted["epss"], 0.42)
        self.assertIsNone(unknown["epss"])
        self.assertEqual((known["product"], known["branch"], known["source"], known["date"]),
                         ("Pagos", "release", "api", "2026-11-23T01:50:00+00:00"))

    def test_prioridades_y_nivel_de_riesgo(self):
        eid = data.create("demo", "normal")
        data.store_result(eid, "trivy", trivy(("CVE-2021-44228", "log4j", "LOW", "2.17.1"),
                                              ("CVE-2023-0001", "a", "MEDIUM", ""),
                                              ("CVE-2023-0002", "b", "HIGH", "2.0"),
                                              ("CVE-2023-0003", "c", "MEDIUM", "1.1")))
        r = reporting.analyze(eid)
        by = {f["cve"]: f for f in r["findings"]}
        self.assertEqual(by["CVE-2021-44228"]["priority"], "P0")  # KEV manda aunque la severidad sea baja
        self.assertEqual(by["CVE-2023-0001"]["priority"], "P1")  # EPSS 42 %
        self.assertEqual(by["CVE-2023-0002"]["priority"], "P2")
        self.assertEqual(by["CVE-2023-0003"]["priority"], "P3")
        self.assertEqual(r["risk_level"], "Crítico")
        self.assertIn("KEV", r["risk_reason"])
        self.assertEqual(r["findings"][0]["cve"], "CVE-2021-44228")  # ordenado por prioridad
        self.assertEqual(by["CVE-2021-44228"]["remediation"], "Actualizar log4j de 1.0 a 2.17.1 o posterior.")
        self.assertIn("Sin versión corregida", by["CVE-2023-0001"]["remediation"])
        self.assertEqual(r["priority_counts"]["P0"], 1)
        self.assertTrue(r["intelligence"]["kev"]["ok"])

    def test_secreto_es_p1_y_nuevos_frente_a_la_anterior(self):
        inst = catalog.add("institution", "Inst")
        prod = catalog.add("product", "Prod", inst["id"])
        comp = catalog.add("component", "Comp", prod["id"])
        repo = catalog.add("repository", "repo", comp["id"])
        first = data.create("demo", "normal", repository_id=repo["id"])
        data.store_result(first, "trivy", trivy(("CVE-2023-0003", "c", "MEDIUM", "1.1")))
        data.set_state(first, "succeeded", "")
        second = data.create("demo", "normal", repository_id=repo["id"])
        data.store_result(second, "trivy", trivy(("CVE-2023-0003", "c", "MEDIUM", "1.1"), ("CVE-2023-0002", "b", "HIGH", "2.0")))
        data.store_result(second, "trivy-fs", json.dumps({"SchemaVersion": 2, "Results": [{"Target": "app.py", "Secrets": [
            {"RuleID": "github-pat", "Severity": "CRITICAL", "Title": "GitHub PAT", "StartLine": 3}]}]}).encode())
        r = reporting.analyze(second)
        nuevos = {f["rule"] for f in r["findings"] if f["nuevo"]}
        self.assertEqual(nuevos, {"CVE-2023-0002", "github-pat"})
        self.assertEqual(r["new_findings"], 2)
        secret = [f for f in r["findings"] if f["capability"] == "Secretos"][0]
        self.assertEqual(secret["priority"], "P1")
        self.assertIn("Revocar", secret["remediation"])

    def test_kev_corto_o_caido_no_borra_lo_anterior(self):
        inteligencia.refresh_kev(force=True, fetch=lambda url, limit: b'{"vulnerabilities": []}')
        self.assertFalse(inteligencia.status()["kev"]["ok"])
        kev, _ = inteligencia.lookup({"CVE-2021-44228"})
        self.assertEqual(kev, {"CVE-2021-44228"})

    def test_desactivar_no_consulta(self):
        inteligencia.set_enabled("admin", False)
        self.assertFalse(inteligencia.refresh_all(force=True)["enabled"])


if __name__ == "__main__":
    unittest.main()
