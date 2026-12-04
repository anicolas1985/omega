import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
REGLAS = RAIZ / "motores" / "semgrep" / "reglas.yml"
MUESTRAS = Path(__file__).resolve().parent / "fixtures_angular"

# Líneas inseguras de ejemplo.ts y plantilla.html. Las líneas seguras no deben aparecer.
ESPERADAS = {
    ("ejemplo.ts", 10): "omega-angular-bypass-sanitizador",
    ("ejemplo.ts", 11): "omega-angular-sanitize-none",
    ("ejemplo.ts", 12): "omega-angular-innerhtml-directo",
    ("plantilla.html", 1): "omega-angular-plantilla-innerhtml",
}


class ReglasAngular(unittest.TestCase):
    def test_ids_unicos_y_cubren_angular(self):
        ids = [l.split("id:")[1].strip() for l in REGLAS.read_text().splitlines() if l.strip().startswith("- id:")]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len([i for i in ids if "angular" in i]), 4)

    @unittest.skipUnless(shutil.which("semgrep"), "semgrep no instalado")
    def test_detecta_lo_esperado_y_no_marca_codigo_seguro(self):
        # Semgrep ignora las carpetas llamadas tests: se copian las muestras a una temporal.
        with tempfile.TemporaryDirectory() as tmp:
            for f in MUESTRAS.iterdir():
                shutil.copy(f, tmp)
            r = subprocess.run(["semgrep", "scan", "--config", str(REGLAS), "--json", "--metrics", "off",
                                "--disable-version-check", "--quiet", tmp],
                               capture_output=True, text=True, timeout=280)
        hallazgos = {}
        for x in __import__("json").loads(r.stdout)["results"]:
            hallazgos[(Path(x["path"]).name, x["start"]["line"])] = x["check_id"].rsplit(".", 1)[-1]
        for clave, regla in ESPERADAS.items():
            self.assertEqual(hallazgos.get(clave), regla, clave)
        self.assertEqual(set(hallazgos), set(ESPERADAS), "marcó líneas que deben ser seguras")


if __name__ == "__main__":
    unittest.main()
