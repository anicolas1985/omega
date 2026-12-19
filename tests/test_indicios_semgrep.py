"""Contrasta la localización exacta de las señales, sin ejecutar código de las muestras."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures_indicios"
CONFIG = ROOT / "motores/semgrep/reglas.yml"


def esperadas():
    return {(path.name, number, line.split("ESPERA ")[1].strip())
            for path in (FIXTURES / "indicadores.py", FIXTURES / "indicadores.js")
            for number, line in enumerate(path.read_text().splitlines(), 1) if "ESPERA " in line}


def verificar(datos):
    if datos["errors"]:
        raise AssertionError(datos["errors"])
    actual = {(Path(r["path"]).name, r["start"]["line"], r["check_id"].split(".")[-1])
              for r in datos["results"] if "omega-indicio-" in r["check_id"]}
    if actual != esperadas():
        raise AssertionError(f"Diferencias en indicios: {actual ^ esperadas()}")


class IndiciosTest(unittest.TestCase):
    def test_cada_regla_tiene_muestra(self):
        reglas = {s.strip()[6:] for s in CONFIG.read_text().splitlines()
                  if s.strip().startswith("- id: omega-indicio-")}
        self.assertEqual(reglas, {r for _, _, r in esperadas()})

    @unittest.skipUnless(shutil.which("semgrep"), "se ejecuta obligatoriamente al construir la imagen")
    def test_semgrep(self):
        # Semgrep excluye tests/ por defecto. Reproducir la carpeta /src de la imagen.
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(FIXTURES, Path(tmp) / "src")
            datos = subprocess.check_output(["semgrep", "scan", "--config", CONFIG, "--metrics", "off",
                                             "--disable-version-check", "--json", "--quiet", "src"],
                                            cwd=tmp, timeout=90)
        verificar(json.loads(datos))


if __name__ == "__main__":
    import sys
    verificar(json.load(sys.stdin))
