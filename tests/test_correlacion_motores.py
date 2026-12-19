"""Correlación cross-engine para secretos y hallazgos SAST/flujo de datos."""
import json
import tempfile
import unittest
from pathlib import Path

from omega import analisis, auth, data, inteligencia, reporting


def _hallazgo(motor, capability, rule, path, line, severity="alta", **extra):
    return {
        "id": f"{motor}-{rule}-{path}-{line}",
        "engine": motor,
        "capability": capability,
        "rule": rule,
        "path": path,
        "line": line,
        "severity": severity,
        "priority": "pendiente_contexto",
        "message": f"{rule} en {path}",
        **extra,
    }


class CorrelacionMotoresTest(unittest.TestCase):
    def test_unir_secretos_misma_ubicacion_y_distinto_commit(self):
        entrada = [
            _hallazgo("gitleaks", "Secretos", "github-pat", "./src/config.py", 12, "alta"),
            _hallazgo("trufflehog", "Secretos", "Github", "src/config.py", 12, "critica",
                      remediation="Rotar token"),
            _hallazgo("gitleaks", "Secretos", "github-pat", "src/config.py", 12, "alta",
                      commit="a" * 40),
            _hallazgo("gitleaks", "Secretos", "generic-key", "src/config.py", None, "alta"),
        ]
        salida = analisis.unir_secretos(entrada)
        self.assertEqual(len(salida), 3)
        actual = next(f for f in salida if f.get("line") == 12 and not f.get("commit"))
        self.assertEqual(actual["motores"], ["gitleaks", "trufflehog"])
        self.assertEqual(actual["severity"], "critica")
        self.assertEqual(actual["reglas"], ["Github", "github-pat"])
        self.assertEqual(actual["remediation"], "Rotar token")

    def test_unir_sast_por_ruta_linea_y_cwe(self):
        entrada = [
            _hallazgo("semgrep", "SAST", "python.sqli", "/repo/app/db.py", 40, "alta", cwe="cwe-89"),
            _hallazgo("bearer", "Flujo de datos", "python_lang_sql_injection", "app/db.py", 40, "critica",
                      message="SQL injection (CWE-89)"),
            _hallazgo("semgrep", "SAST", "python.xss", "app/db.py", 40, "media", cwe="CWE-79"),
        ]
        salida = analisis.unir_sast(entrada)
        self.assertEqual(len(salida), 2)
        sqli = next(f for f in salida if f.get("cwe") == "CWE-89")
        self.assertEqual(sqli["motores"], ["bearer", "semgrep"])
        self.assertEqual(sqli["severity"], "critica")
        self.assertEqual(sqli["capability"], "Flujo de datos")

    def test_analyze_extrae_cwe_de_sarif_y_correlaciona_en_flujo_completo(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig = data.ROOT
            data.ROOT = Path(tmp)
            try:
                data.initialize()
                inteligencia.initialize()
                auth.BOOTSTRAP_FILE = Path(tmp) / "sin-alta"
                auth.initialize()
                inteligencia.set_enabled("admin", False)

                eid = data.create("demo", "normal", motors=["semgrep", "bearer", "gitleaks", "trufflehog"])
                sarif = {
                    "version": "2.1.0",
                    "runs": [{
                        "tool": {"driver": {"rules": [{
                            "id": "omega.sqli",
                            "properties": {"cwe": ["CWE-89: SQL Injection"]},
                            "help": {"text": "Usar consultas parametrizadas."},
                        }]}},
                        "results": [{
                            "ruleId": "omega.sqli",
                            "level": "error",
                            "message": {"text": "Posible SQLi"},
                            "locations": [{"physicalLocation": {
                                "artifactLocation": {"uri": "app/db.py"},
                                "region": {"startLine": 15},
                            }}],
                        }],
                    }]
                }
                bearer = {
                    "engine": "bearer", "schema": 1,
                    "findings": [{
                        "rule": "CWE-89", "severity": "alta", "path": "app/db.py", "line": 15,
                        "message": "Flujo SQLi",
                    }],
                }
                gitleaks = {"engine": "gitleaks", "schema": 1, "history": "completo", "findings": [
                    {"rule": "aws-access-key", "severity": "alta", "path": ".env", "line": 2, "message": "AWS key"}
                ]}
                trufflehog = {"engine": "trufflehog", "schema": 1, "findings": [
                    {"rule": "AWS", "severity": "critica", "path": ".env", "line": 2, "message": "AWS key"}
                ]}
                data.store_result(eid, "semgrep", json.dumps(sarif).encode())
                data.store_result(eid, "bearer", json.dumps(bearer).encode())
                data.store_result(eid, "gitleaks", json.dumps(gitleaks).encode())
                data.store_result(eid, "trufflehog", json.dumps(trufflehog).encode())
                data.set_state(eid, "succeeded", "")

                rep = reporting.analyze(eid)
                self.assertEqual(rep["findings_count"], 2)
                por_cap = {f["capability"]: f for f in rep["findings"]}
                self.assertEqual(por_cap["Flujo de datos"]["motores"], ["bearer", "semgrep"])
                self.assertEqual(por_cap["Secretos"]["motores"], ["gitleaks", "trufflehog"])
            finally:
                data.ROOT = orig


if __name__ == "__main__":
    unittest.main()
