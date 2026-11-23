"""Offline tests only; do not assert live controls were checked."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from control_health import compare

class ComparisonTests(unittest.TestCase):
    def test_match(self):
        self.assertEqual(compare("enabled", "enabled").status, "ok")
    def test_mismatch(self):
        self.assertEqual(compare("enabled", "disabled").status, "deviation")
    def test_missing_fails_closed(self):
        self.assertEqual(compare("enabled", None).status, "not_evaluated")
        self.assertEqual(compare("enabled", "").status, "not_evaluated")
    def test_collection_error(self):
        self.assertEqual(compare("enabled", "enabled", collection_error=True).status, "error")
    def test_invalid_expected(self):
        with self.assertRaises(ValueError):
            compare("", "enabled")
    def test_no_normalization(self):
        self.assertEqual(compare("Enabled", "enabled").status, "deviation")

if __name__ == "__main__":
    unittest.main()
