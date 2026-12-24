import importlib.util
import re
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("limpiar_imagenes", RAIZ / "ops/omega/limpiar-imagenes.py")
limpiar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(limpiar)


class LimpiarImagenes(unittest.TestCase):
    def test_lo_que_usa_el_repositorio_no_esta_en_la_lista(self):
        usados = set()
        for carpeta in ("omega", "infra"):
            for ruta in (RAIZ / carpeta).rglob("*"):
                if ruta.suffix in (".py", ".json", ".yaml"):
                    usados.update(re.findall(r"sha256:[0-9a-f]{64}", ruta.read_text(encoding="utf-8")))
        filas = limpiar.leer(limpiar.LISTA.read_text(encoding="utf-8"))
        self.assertTrue(filas and usados)
        self.assertEqual(limpiar.en_uso(filas, usados), [])

    def test_detecta_imagen_en_uso_y_su_firma(self):
        a, b = "sha256:" + "a" * 64, "sha256:" + "b" * 64
        filas = [("p", a, "v1"), ("p", b, a.replace(":", "-") + ".sig")]
        self.assertEqual(limpiar.en_uso(filas, {a}), filas)

    def test_rechaza_lineas_invalidas(self):
        with self.assertRaises(ValueError):
            limpiar.leer("p latest x\n")


if __name__ == "__main__":
    unittest.main()
