import json
import tempfile
import unittest
from pathlib import Path

from omega import analisis, data, engines, licencias

PROHIBIDAS = ("AGPL", "GPL", "SSPL")


def comp(name, *lics, expression=None):
    licenses = [{"license": {"id": l}} for l in lics]
    if expression:
        licenses.append({"expression": expression})
    return {"type": "library", "name": name, "version": "1.0", "purl": "pkg:npm/" + name + "@1.0",
            "licenses": licenses}


class PoliticaDeLicencias(unittest.TestCase):
    def test_expresiones_spdx(self):
        self.assertTrue(licencias.viola("GPL-3.0-only", PROHIBIDAS))
        self.assertFalse(licencias.viola("LGPL-2.1-only", PROHIBIDAS))
        self.assertFalse(licencias.viola("MIT OR GPL-3.0-or-later", PROHIBIDAS))
        self.assertTrue(licencias.viola("MIT AND AGPL-3.0-only", PROHIBIDAS))
        self.assertTrue(licencias.viola("GPL-2.0-only WITH Classpath-exception-2.0", PROHIBIDAS))
        self.assertFalse(licencias.viola("GPL-3.0", ()))

    def test_evaluar_sbom(self):
        sbom = {"components": [comp("ok", "MIT"), comp("mal", "AGPL-3.0-only"),
                               comp("dual", expression="Apache-2.0 OR GPL-2.0-only"),
                               {"type": "library", "name": "sin", "version": "2"}]}
        infracciones, sin_licencia = licencias.evaluar(sbom, PROHIBIDAS)
        self.assertEqual([i["package"] for i in infracciones], ["mal"])
        self.assertEqual(infracciones[0]["license"], "AGPL-3.0-only")
        self.assertEqual(sin_licencia, 1)

    def test_control_en_catalogo(self):
        self.assertEqual(engines.CHECKS["licenses"][1], "cdxgen")
        self.assertIn("Licencias", engines.capabilities_for("cdxgen", ["sbom", "licenses"]))
        self.assertNotIn("Licencias", engines.capabilities_for("cdxgen", ["sbom"]))
        # El comando de cdxgen no cambia: la política se evalúa en el Core sobre el SBOM.
        self.assertEqual(engines.scan_command("cdxgen", ["licenses"]), engines.CONTRACTS["cdxgen"]["command"])


class LicenciasEnElAnalisis(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def sbom(self):
        return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
            comp("ok", "MIT"), comp("mal", "AGPL-3.0-only"), {"type": "library", "name": "sin"}]}).encode()

    def test_hallazgo_y_cobertura_con_el_control(self):
        eid = data.create("demo", "normal", checks=["sbom", "licenses"])
        data.store_result(eid, "cdxgen", self.sbom())
        result = analisis.analyze(eid, enrich=False)
        found = [f for f in result["findings"] if f["capability"] == "Licencias"]
        self.assertEqual([(f["package"], f["severity"]) for f in found], [("mal", "alta")])
        self.assertEqual(result["coverage"]["Licencias"]["estado"], "cubierta")
        self.assertTrue(any("1 componentes sin licencia" in l for l in result["limitations"]))

    def test_sin_el_control_no_hay_hallazgos_y_queda_sin_cobertura(self):
        eid = data.create("demo", "normal", checks=["sbom"])
        data.store_result(eid, "cdxgen", self.sbom())
        result = analisis.analyze(eid, enrich=False)
        self.assertFalse([f for f in result["findings"] if f["capability"] == "Licencias"])
        self.assertEqual(result["coverage"]["Licencias"]["estado"], "sin_cobertura")


if __name__ == "__main__":
    unittest.main()
