import runpy
import unittest
from datetime import datetime, timezone
from pathlib import Path

MODULO = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ops/omega/vigilar-runner.py"))
AHORA = datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc)


def consultar(ruta):
    if "status=queued" in ruta:
        return {"workflow_runs": [{"id": 1, "run_attempt": 1, "name": "omega · ci/cd"}]}
    return {"jobs": [
        {"name": "smoke-desa", "status": "queued", "labels": ["self-hosted", "linux", "omega"], "created_at": "2026-12-22T13:00:00Z"},
        {"name": "desplegar", "status": "queued", "labels": ["self-hosted", "linux", "omega"], "created_at": "2026-12-22T13:50:00Z"},
        {"name": "probar", "status": "queued", "labels": ["ubuntu-24.04"], "created_at": "2026-12-22T12:00:00Z"},
    ]}


class VigilarRunner(unittest.TestCase):
    def test_solo_marca_jobs_del_runner_propio_en_cola_hace_mas_del_limite(self):
        self.assertEqual(MODULO["trabados"]("o/r", 30, consultar, AHORA), [("omega · ci/cd", "smoke-desa", 60)])


if __name__ == "__main__":
    unittest.main()
