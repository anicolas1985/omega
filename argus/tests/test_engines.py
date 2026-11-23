import json
import unittest
from pathlib import Path

CATALOG = Path(__file__).resolve().parents[1] / "catalog" / "engines.json"

class EngineCatalogTest(unittest.TestCase):
    def test_catalog_requires_explicit_enablement(self):
        data = json.loads(CATALOG.read_text(encoding="utf-8"))
        self.assertFalse(data["default_enabled"])
        engines = data["engines"]
        self.assertEqual(len({e["id"] for e in engines}), len(engines))
        self.assertEqual([e["id"] for e in engines if e["kind"] == "community" and e["enabled"]], ["kubescape"])
        self.assertEqual(next(e for e in engines if e["id"] == "docker-bench")["image"], None)
        self.assertTrue(all("source" in e for e in engines if e["kind"] == "community"))

    def test_no_unverified_image_is_runnable(self):
        data = json.loads(CATALOG.read_text(encoding="utf-8"))
        for e in data["engines"]:
            if e["kind"] == "community" and e.get("enabled"):
                self.assertTrue(e.get("image") and e.get("digest", "").startswith("sha256:"),
                                e["id"] + " necesita imagen inmutable")
if __name__ == "__main__":
    unittest.main()
