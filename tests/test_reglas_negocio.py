import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
REGLAS = RAIZ / "motores" / "semgrep" / "reglas.yml"
MUESTRAS = Path(__file__).resolve().parent / "fixtures_negocio"
MARCA = re.compile(r"ESPERA\s+([\w\-, ]+?)\s*$")
INICIO_SEGURO = "--- SEGURO"
CLASES = ("authz-ausente", "idor", "mass-assignment", "precio-cliente", "carrera", "salto-estado")


def ids_negocio():
    ids = [l.split("id:")[1].strip() for l in REGLAS.read_text().splitlines() if l.strip().startswith("- id:")]
    return ids, [i for i in ids if i.startswith("omega-negocio-")]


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


class ReglasNegocio(unittest.TestCase):
    def test_ids_unicos_y_cada_clase_cubre_los_frameworks(self):
        ids, negocio = ids_negocio()
        self.assertEqual(len(ids), len(set(ids)))
        # java (Spring), csharp (ASP.NET Core), js (Express, también TypeScript) y ts (NestJS).
        requeridas = {
            "java": CLASES + ("jwt-alg-none", "jwt-secreto-fijo"),
            "csharp": CLASES + ("jwt-alg-none", "jwt-secreto-fijo"),
            "js": CLASES + ("jwt-alg-none", "jwt-secreto-fijo"),
            "ts": ("authz-ausente", "idor", "mass-assignment", "precio-cliente", "jwt-secreto-fijo"),
            # python (Flask, FastAPI), go (Gin, GORM), kt (Spring en Kotlin), php (Laravel) y rb (Rails).
            "py": CLASES + ("jwt-alg-none", "jwt-secreto-fijo"),
            "go": CLASES + ("jwt-alg-none", "jwt-secreto-fijo"),
            "kt": CLASES + ("jwt-alg-none", "jwt-secreto-fijo"),
            "php": CLASES + ("jwt-alg-none", "jwt-secreto-fijo"),
            "rb": CLASES + ("jwt-alg-none", "jwt-secreto-fijo"),
        }
        for prefijo, clases in requeridas.items():
            for clase in clases:
                self.assertTrue([i for i in negocio if i.startswith(f"omega-negocio-{prefijo}-{clase}")],
                                (prefijo, clase))

    def test_las_reglas_declaran_cobertura_heuristica(self):
        texto = REGLAS.read_text()
        for bloque in texto.split("\n  - id: ")[1:]:
            if bloque.startswith("omega-negocio-"):
                self.assertIn("cobertura: heuristica", bloque, bloque.splitlines()[0])

    @unittest.skipUnless(shutil.which("semgrep"), "semgrep no instalado")
    def test_detecta_lo_esperado_y_no_marca_codigo_seguro(self):
        esperado, seguras = esperadas()
        self.assertGreaterEqual(len(esperado), 45)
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
        self.assertEqual(sorted(k for k in vistos if k not in esperado), [])
        self.assertEqual([k for k in vistos if k[1] >= seguras[k[0]]], [])
        # Cada regla de negocio se ejerce al menos una vez en las muestras vulnerables.
        _, negocio = ids_negocio()
        usadas = {i for reglas in esperado.values() for i in reglas}
        self.assertEqual(sorted(set(negocio) - usadas), [])


if __name__ == "__main__":
    unittest.main()
