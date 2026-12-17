"""Reglas `banco.*` (omega/reglas_datos.yaml): viajan con el Core, no con la imagen de Semgrep. Cada fixture marca con
`ESPERA <regla>` la línea que sí debe detectarse; en el resto, esas reglas deben quedar en silencio."""
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
REGLAS = RAIZ / "omega" / "reglas_datos.yaml"
MUESTRAS = Path(__file__).resolve().parent / "fixtures_datos"
MARCA = re.compile(r"ESPERA\s+(banco\.[a-z0-9-]+)")

# Reglas cuyo comportamiento fija esta prueba. El resto de `banco.*` no se compara.
BAJO_PRUEBA = {"banco.pan-hardcodeado", "banco.log-dato-sensible", "banco.debug-activado"}
# Un YAML no admite un comentario al final de `debug: true` sin romper la regla: se declara aparte.
SIN_MARCA = {("application.yml", 2, "banco.debug-activado")}


def esperadas():
    esperado = set(SIN_MARCA)
    for muestra in MUESTRAS.iterdir():
        for numero, linea in enumerate(muestra.read_text(encoding="utf-8").splitlines(), 1):
            for regla in MARCA.findall(linea):
                esperado.add((muestra.name, numero, regla))
    return esperado


class ReglasDeDatos(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.resultados = None
        if not shutil.which("semgrep"):
            return
        # Semgrep ignora las carpetas llamadas tests: se copian las muestras a una temporal.
        with tempfile.TemporaryDirectory() as tmp:
            for muestra in MUESTRAS.iterdir():
                shutil.copy(muestra, tmp)
            r = subprocess.run(["semgrep", "scan", "--config", str(REGLAS), "--json", "--metrics", "off",
                                "--disable-version-check", "--quiet", tmp],
                               capture_output=True, text=True, timeout=280)
        cls.resultados = json.loads(r.stdout)

    def setUp(self):
        if self.resultados is None:
            self.skipTest("semgrep no instalado")

    def test_sin_errores_de_parseo(self):
        self.assertEqual(self.resultados["errors"], [])

    def test_las_reglas_bajo_prueba_existen_en_el_archivo(self):
        ids = {l.split("id:")[1].strip() for l in REGLAS.read_text(encoding="utf-8").splitlines()
               if l.strip().startswith("- id:")}
        self.assertLessEqual(BAJO_PRUEBA, ids)

    def test_detecta_lo_inseguro_y_calla_en_lo_seguro(self):
        vistos = set()
        for x in self.resultados["results"]:
            regla = x["check_id"][x["check_id"].index("banco."):]
            if regla in BAJO_PRUEBA:
                vistos.add((Path(x["path"]).name, x["start"]["line"], regla))
        esperado = esperadas()
        self.assertEqual(sorted(esperado - vistos), [], "no detectó lo inseguro")
        self.assertEqual(sorted(vistos - esperado), [], "marcó código seguro")


if __name__ == "__main__":
    unittest.main()
