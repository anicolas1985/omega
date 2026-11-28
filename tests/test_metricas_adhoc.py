import tempfile
import unittest
from pathlib import Path

from omega import auth, catalog, data
from omega.web import dashboard


class MetricasAdHocTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.saved = (data.ROOT, auth.BOOTSTRAP_FILE)
        data.ROOT = root / "datos"
        auth.BOOTSTRAP_FILE = root / "sin-alta"
        data.initialize()
        inst = catalog.add("institution", "Inst")
        prod = catalog.add("product", "Home Banking", inst["id"])
        comp = catalog.add("component", "API Pagos", prod["id"])
        repo = catalog.add("repository", "pagos-api", comp["id"])
        self.catalogada = data.create("demo", "normal", repository_id=repo["id"])
        self.adhoc = data.create("demo", "normal", source_name="subido.zip")

    def tearDown(self):
        data.ROOT, auth.BOOTSTRAP_FILE = self.saved
        self.temp.cleanup()

    def test_el_tablero_no_cuenta_las_evaluaciones_ad_hoc(self):
        resumen = dashboard.dashboard({})
        ids = {r["id"] for r in resumen["recent"]}
        self.assertEqual(resumen["runs"], 1)
        self.assertIn(self.catalogada, ids)
        self.assertNotIn(self.adhoc, ids)

    def test_la_evaluacion_ad_hoc_sigue_existiendo(self):
        runs, _, _, _ = dashboard.scoped_runs({})
        self.assertEqual({r["id"] for r in runs}, {self.catalogada, self.adhoc})


if __name__ == "__main__":
    unittest.main()
