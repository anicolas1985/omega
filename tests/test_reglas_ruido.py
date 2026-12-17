"""Reglas de la imagen de Semgrep que antes marcaban código seguro. Cada fixture marca con `ESPERA <regla>`
la línea que sí debe detectarse; en el resto, esas reglas deben quedar en silencio."""
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
REGLAS = RAIZ / "motores" / "semgrep" / "reglas.yml"
MUESTRAS = Path(__file__).resolve().parent / "fixtures_ruido"
MARCA = re.compile(r"ESPERA\s+(omega-[a-z0-9-]+)")

# Solo se comparan estas reglas: las demás pueden dispararse en los fixtures sin que importe acá.
BAJO_PRUEBA = {
    "omega-poc-javascript-eval", "omega-poc-python-eval", "omega-java-xxe-sin-deshabilitar",
    "omega-java-tls-sin-validar", "omega-spring-endpoints-sin-autenticacion", "omega-spring-csrf-deshabilitado",
    "omega-angular-innerhtml-directo", "omega-angular-plantilla-innerhtml",
}
# Se siguen detectando, pero ya no como advertencia: son lo habitual en una API sin estado o ya sanitizado.
SEVERIDAD = {"omega-spring-csrf-deshabilitado": "INFO", "omega-angular-plantilla-innerhtml": "INFO"}


def esperadas():
    esperado = set()
    for muestra in MUESTRAS.iterdir():
        for numero, linea in enumerate(muestra.read_text(encoding="utf-8").splitlines(), 1):
            for regla in MARCA.findall(linea):
                esperado.add((muestra.name, numero, regla))
    return esperado


class ReglasSinRuido(unittest.TestCase):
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

    def test_los_marcadores_cubren_todas_las_reglas_bajo_prueba(self):
        self.assertEqual({regla for _, _, regla in esperadas()}, BAJO_PRUEBA)

    def test_sin_errores_de_parseo(self):
        self.assertEqual(self.resultados["errors"], [])

    def test_detecta_lo_inseguro_y_calla_en_lo_seguro(self):
        vistos = {(Path(x["path"]).name, x["start"]["line"], x["check_id"].split(".")[-1])
                  for x in self.resultados["results"]}
        vistos = {v for v in vistos if v[2] in BAJO_PRUEBA}
        esperado = esperadas()
        self.assertEqual(sorted(esperado - vistos), [], "no detectó lo inseguro")
        self.assertEqual(sorted(vistos - esperado), [], "marcó código seguro")

    def test_severidad_de_las_reglas_que_pasaron_a_informativas(self):
        por_regla = {x["check_id"].split(".")[-1]: x["extra"]["severity"] for x in self.resultados["results"]}
        for regla, severidad in SEVERIDAD.items():
            self.assertEqual(por_regla.get(regla), severidad, regla)


if __name__ == "__main__":
    unittest.main()
