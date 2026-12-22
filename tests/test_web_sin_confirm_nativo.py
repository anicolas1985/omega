"""Las confirmaciones de la interfaz son el <dialog> propio de app.js, no el confirm() del navegador."""
import re
import unittest
from pathlib import Path

WEB = Path(__file__).resolve().parents[1] / "omega" / "web"
NATIVO = re.compile(r"\b(?:window\.)?confirm\s*\(")


class SinConfirmNativoTest(unittest.TestCase):
    def test_los_scripts_propios_no_usan_confirm(self):
        for ruta in sorted(WEB.glob("*.js")):
            codigo = ruta.read_text(encoding="utf-8")
            codigo = re.sub(r"/\*.*?\*/|//[^\n]*", "", codigo, flags=re.S)
            self.assertIsNone(NATIVO.search(codigo), ruta.name)

    def test_las_confirmaciones_usan_la_funcion_propia(self):
        self.assertIn("function confirmar(", (WEB / "app.js").read_text(encoding="utf-8"))
        self.assertIn("await confirmar(", (WEB / "administracion.js").read_text(encoding="utf-8"))

    def test_los_scripts_propios_no_usan_prompt_nativo(self):
        for ruta in sorted(WEB.glob("*.js")):
            codigo = re.sub(r"/\*.*?\*/|//[^\n]*", "", ruta.read_text(encoding="utf-8"), flags=re.S)
            self.assertIsNone(re.search(r"\b(?:window\.)?prompt\s*\(", codigo), ruta.name)
        self.assertIn("function pedir(", (WEB / "app.js").read_text(encoding="utf-8"))
        self.assertIn("await pedir(", (WEB / "administracion.js").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
