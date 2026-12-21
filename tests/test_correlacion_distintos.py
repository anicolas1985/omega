"""Estabilidad de ids y uniones de la correlación entre motores (SAST, flujo de datos y secretos)."""
import json
import tempfile
import unittest
from pathlib import Path

from omega import analisis, auth, catalog, data, inteligencia, reporting


def _h(motor, capability, regla, ruta, linea, severidad="alta", **extra):
    return {"id": "previo-%s-%s-%s" % (motor, regla, linea), "engine": motor, "capability": capability,
            "rule": regla, "path": ruta, "line": linea, "severity": severidad,
            "priority": "pendiente_contexto", "message": regla, **extra}


def _correlacionar(lista):
    """Los mismos pasos que `analyze`: identidad estable y después las uniones."""
    analisis._identidad_estable(lista)
    return analisis.unir_sast(analisis.unir_secretos(analisis.unir_sca(lista)))


def _sast(linea, cwe="CWE-89", regla="py.sqli", severidad="alta", motor="semgrep"):
    extra = {"cwe": cwe} if cwe else {}
    return _h(motor, "SAST", regla, "app/db.py", linea, severidad, **extra)


class SumiderosDistintos(unittest.TestCase):
    def test_dos_sumideros_de_la_misma_regla_en_una_linea_son_dos_filas(self):
        salida = _correlacionar([_sast(10), _sast(10)])
        self.assertEqual(len(salida), 2)
        self.assertEqual(len({f["id"] for f in salida}), 2)

    def test_sumideros_repetidos_se_siguen_uniendo_entre_motores(self):
        def bearer():
            return _h("bearer", "Flujo de datos", "python_lang_sql_injection", "app/db.py", 10, "alta", cwe="CWE-89")
        salida = _correlacionar([_sast(10), _sast(10), bearer(), bearer()])
        self.assertEqual(len(salida), 2)
        self.assertTrue(all(f["motores"] == ["bearer", "semgrep"] for f in salida))


class SecretosDistintos(unittest.TestCase):
    def test_dos_secretos_distintos_en_la_misma_linea_y_commit_son_dos_filas(self):
        commit = "a" * 40
        lista = [_h("gitleaks", "Secretos", "gitleaks/aws-access-key", ".env", 2, commit=commit),
                 _h("gitleaks", "Secretos", "gitleaks/github-pat", ".env", 2, commit=commit)]
        salida = _correlacionar(lista)
        self.assertEqual(len(salida), 2)
        self.assertEqual(len({f["id"] for f in salida}), 2)

    def test_dos_motores_sobre_el_mismo_secreto_dan_una_fila(self):
        salida = _correlacionar([_h("gitleaks", "Secretos", "gitleaks/aws-access-key", ".env", 2),
                                 _h("trufflehog", "Secretos", "trufflehog/AWS", ".env", 2, "critica")])
        self.assertEqual(len(salida), 1)
        self.assertEqual(salida[0]["motores"], ["gitleaks", "trufflehog"])

    def test_dos_secretos_por_motor_se_emparejan_y_dan_dos_filas(self):
        salida = _correlacionar([
            _h("gitleaks", "Secretos", "gitleaks/github-pat", ".env", 2),
            _h("gitleaks", "Secretos", "gitleaks/aws-access-key", ".env", 2),
            _h("trufflehog", "Secretos", "trufflehog/Github", ".env", 2),
            _h("trufflehog", "Secretos", "trufflehog/AWS", ".env", 2)])
        self.assertEqual(len(salida), 2)
        self.assertEqual(sorted(tuple(f["motores"]) for f in salida), [("gitleaks", "trufflehog")] * 2)


def _sarif(*resultados, cwe="CWE-89: SQL Injection"):
    return json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"rules": [{"id": "omega.sqli", "properties": {"cwe": [cwe]}}]}},
        "results": [{"ruleId": "omega.sqli", "level": "error", "message": {"text": "SQLi"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"},
                                                         "region": {"startLine": linea, "startColumn": col}}}]}
                    for linea, col in resultados]}]}).encode()


class SumiderosEnElFlujoCompleto(unittest.TestCase):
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

    def evaluacion(self, rama, *resultados):
        eid = data.create("demo", "normal", motors=["semgrep"], repository_id=self.repo, branch=rama)
        data.store_result(eid, "semgrep", _sarif(*resultados))
        data.set_state(eid, "succeeded", "")
        return eid

    def test_dos_sumideros_de_la_misma_regla_en_una_linea_dan_dos_hallazgos(self):
        rep = reporting.analyze(self.evaluacion("desa", (10, 5), (10, 40)))
        self.assertEqual(rep["findings_count"], 2)
        self.assertEqual(len({f["id"] for f in rep["findings"]}), 2)

    def test_el_mismo_resultado_repetido_de_semgrep_no_se_duplica(self):
        rep = reporting.analyze(self.evaluacion("desa", (10, 5), (10, 5)))
        self.assertEqual(rep["findings_count"], 1)



if __name__ == "__main__":
    unittest.main()
