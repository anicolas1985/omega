import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
REGLAS = RAIZ / "motores" / "semgrep" / "reglas.yml"
MUESTRAS = Path(__file__).resolve().parent / "fixtures_java"

ESPERADAS = {
    ("Demo.java", 3): "omega-java-credencial-escrita",
    ("Demo.java", 6): "omega-java-sql-concatenado",
    ("Demo.java", 7): "omega-java-ejecucion-comandos",
    ("Demo.java", 8): "omega-java-deserializacion-insegura",
    ("Demo.java", 9): "omega-java-hash-debil",
    ("Demo.java", 10): "omega-java-cifrado-debil",
    ("Demo.java", 11): "omega-java-aleatorio-no-seguro",
    ("Demo.java", 12): "omega-spring-redireccion-abierta",
    ("Demo.java", 13): "omega-java-xxe-sin-deshabilitar",
    ("Sec.java", 1): "omega-spring-cors-abierto",
    ("Sec.java", 2): "omega-spring-csrf-deshabilitado",
}


class ReglasJava(unittest.TestCase):
    def test_ids_unicos_y_cubren_java(self):
        ids = [l.split("id:")[1].strip() for l in REGLAS.read_text().splitlines() if l.strip().startswith("- id:")]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len([i for i in ids if "java" in i or "spring" in i]), 10)

    @unittest.skipUnless(shutil.which("semgrep"), "semgrep no instalado")
    def test_detecta_lo_esperado_y_no_marca_codigo_seguro(self):
        # Semgrep ignora las carpetas llamadas tests: se copian las muestras a una temporal.
        with tempfile.TemporaryDirectory() as tmp:
            for f in MUESTRAS.glob("*.java"):
                shutil.copy(f, tmp)
            r = subprocess.run(["semgrep", "scan", "--config", str(REGLAS), "--json", "--metrics", "off",
                                "--disable-version-check", "--quiet", tmp],
                               capture_output=True, text=True, timeout=240)
        datos = json.loads(r.stdout)
        self.assertEqual(datos["errors"], [])
        vistos = {}
        for x in datos["results"]:
            vistos.setdefault((Path(x["path"]).name, x["start"]["line"]), set()).add(x["check_id"].split(".")[-1])
        for clave, regla in ESPERADAS.items():
            self.assertIn(regla, vistos.get(clave, set()), clave)
        lineas_seguras = [k for k in vistos if k[0] == "Demo.java" and k[1] >= 16]
        self.assertEqual(lineas_seguras, [])


if __name__ == "__main__":
    unittest.main()
