import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
REGLAS = RAIZ / "motores" / "semgrep" / "reglas.yml"
MUESTRAS = Path(__file__).resolve().parent / "fixtures_csharp"
MARCA = re.compile(r"ESPERA\s+([\w\-, ]+?)\s*(?:\*@)?\s*$")
INICIO_SEGURO = "--- SEGURO"


def esperadas():
    """Lee de cada muestra las líneas anotadas con 'ESPERA regla[, regla]'."""
    resultado, seguras = {}, {}
    for archivo in sorted(MUESTRAS.iterdir()):
        lineas = archivo.read_text(encoding="utf-8").splitlines()
        seguras[archivo.name] = next(i for i, l in enumerate(lineas, 1) if INICIO_SEGURO in l)
        for numero, linea in enumerate(lineas, 1):
            m = MARCA.search(linea)
            if m:
                resultado[(archivo.name, numero)] = {r.strip() for r in m.group(1).split(",")}
    return resultado, seguras


class ReglasCsharp(unittest.TestCase):
    def test_ids_unicos_y_cantidad_minima(self):
        ids = [l.split("id:")[1].strip() for l in REGLAS.read_text().splitlines() if l.strip().startswith("- id:")]
        self.assertEqual(len(ids), len(set(ids)))
        csharp = [i for i in ids if i.startswith("omega-csharp-")]
        self.assertGreaterEqual(len(csharp), 25)
        self.assertGreaterEqual(len([i for i in csharp if i.startswith("omega-csharp-flujo-")]), 5)

    def test_las_reglas_de_flujo_son_taint(self):
        texto = REGLAS.read_text()
        for bloque in texto.split("\n  - id: ")[1:]:
            if bloque.startswith("omega-csharp-flujo-"):
                self.assertIn("mode: taint", bloque, bloque.splitlines()[0])

    @unittest.skipUnless(shutil.which("semgrep"), "semgrep no instalado")
    def test_detecta_lo_esperado_y_no_marca_codigo_seguro(self):
        esperado, seguras = esperadas()
        self.assertGreaterEqual(len(esperado), 50)
        # Semgrep ignora las carpetas llamadas tests: se copian las muestras a una temporal.
        with tempfile.TemporaryDirectory() as tmp:
            for f in MUESTRAS.iterdir():
                shutil.copy(f, tmp)
            r = subprocess.run(["semgrep", "scan", "--config", str(REGLAS), "--json", "--metrics", "off",
                                "--disable-version-check", "--quiet", tmp],
                               capture_output=True, text=True, timeout=300)
        datos = json.loads(r.stdout)
        self.assertEqual(datos["errors"], [])
        vistos = {}
        for x in datos["results"]:
            vistos.setdefault((Path(x["path"]).name, x["start"]["line"]), set()).add(x["check_id"].split(".")[-1])
        for clave, reglas in esperado.items():
            self.assertLessEqual(reglas, vistos.get(clave, set()), clave)
        # Nada fuera de las líneas anotadas: ni en el código vulnerable ni en el seguro.
        inesperados = sorted(k for k in vistos if k not in esperado)
        self.assertEqual(inesperados, [])
        self.assertEqual([k for k in vistos if k[1] >= seguras[k[0]]], [])


if __name__ == "__main__":
    unittest.main()
