"""Borrado de escaneos (escaner/borrado.py) y su pantalla de confirmación en la web."""
import importlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from escaner import borrado

VIEJO, NUEVO, OTRO = "20261101-100000_aaaaaaa", "20261115-200035_3b1f611", "20261110-090000_bbbbbbb"


class Base(unittest.TestCase):
    def setUp(self):
        self.raiz = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.raiz, True)
        self.informes, self.historial = self.raiz / "informes", self.raiz / "historial"
        (self.historial / "logs").mkdir(parents=True)
        for repo, escaneos in (("pagos", (VIEJO, NUEVO)), ("otro", (OTRO,))):
            for nombre in escaneos:
                carpeta = self.informes / repo / nombre
                carpeta.mkdir(parents=True)
                (carpeta / "hallazgos.json").write_text('{"hallazgos": []}')
                (carpeta.parent / f"{nombre}.zip").write_bytes(b"zip")
            (self.informes / repo / "ultimo.txt").write_text(escaneos[-1] + "\n")
        corridas = [
            {"repo": "dueno/pagos", "informe": f"pagos/{VIEJO}", "log": "logs/a.log"},
            {"repo": "dueno/pagos", "informe": f"pagos/{NUEVO}", "log": "logs/b.log"},
            {"repo": "dueno/pagos", "informe": None, "resultado": "falla", "log": "logs/c.log"},
            {"repo": "dueno/otro", "informe": f"otro/{OTRO}", "log": "logs/d.log"},
        ]
        (self.historial / "corridas.jsonl").write_text("".join(json.dumps(c) + "\n" for c in corridas) + "línea rota\n")
        for log in "abcd":
            (self.historial / "logs" / f"{log}.log").write_text("x")

    def corridas(self):
        lineas = (self.historial / "corridas.jsonl").read_text().splitlines()
        return [json.loads(l)["log"] for l in lineas if l.startswith("{")]


class Borrado(Base):
    def test_plan_de_un_escaneo(self):
        plan = borrado.planear(self.informes, self.historial, "pagos", NUEVO)
        self.assertEqual((plan.escaneos, plan.corridas, plan.logs), ([NUEVO], 1, ["b.log"]))
        self.assertGreater(plan.bytes, 0)

    def test_borrar_el_ultimo_deja_al_anterior_como_ultimo(self):
        borrado.borrar(self.informes, self.historial, "pagos", NUEVO)
        self.assertFalse((self.informes / "pagos" / NUEVO).exists())
        self.assertFalse((self.informes / "pagos" / f"{NUEVO}.zip").exists())
        self.assertEqual((self.informes / "pagos" / "ultimo.txt").read_text().strip(), VIEJO)
        self.assertEqual(self.corridas(), ["logs/a.log", "logs/c.log", "logs/d.log"])
        self.assertFalse((self.historial / "logs" / "b.log").exists())
        self.assertIn("línea rota", (self.historial / "corridas.jsonl").read_text(), "lo que no entiende no lo toca")

    def test_borrar_todo_el_repo(self):
        plan = borrado.borrar(self.informes, self.historial, "pagos")
        self.assertEqual((sorted(plan.escaneos), plan.corridas), (sorted([VIEJO, NUEVO]), 3))
        self.assertFalse((self.informes / "pagos").exists())
        self.assertEqual(self.corridas(), ["logs/d.log"], "también se va la corrida que falló sin informe")
        self.assertTrue((self.informes / "otro" / OTRO).is_dir(), "el otro repo no se toca")

    def test_nombres_invalidos(self):
        for repo, escaneo in (("..", None), ("../historial", None), ("pagos", "../../historial"), ("pagos", "no-existe"),
                              ("inexistente", None), ("", None)):
            with self.assertRaises(borrado.ErrorBorrado, msg=f"{repo}/{escaneo}"):
                borrado.borrar(self.informes, self.historial, repo, escaneo)
        self.assertTrue((self.historial / "corridas.jsonl").is_file())

    def test_no_borra_lo_que_se_esta_escaneando(self):
        (self.historial / "en_curso.json").write_text(json.dumps({"repo": "pagos", "etapa": "herramientas"}))
        with self.assertRaises(borrado.ErrorBorrado) as caso:
            borrado.borrar(self.informes, self.historial, "pagos", VIEJO)
        self.assertIn("se está escaneando", str(caso.exception))
        borrado.borrar(self.informes, self.historial, "otro")  # otro repo sí


class WebBorrado(Base):
    def setUp(self):
        super().setUp()
        (self.raiz / "config").mkdir()
        entorno = {"OMEGA_WEB_CONFIG": str(self.raiz / "config"), "OMEGA_WEB_HISTORIAL": str(self.historial),
                   "OMEGA_WEB_INFORMES": str(self.informes), "OMEGA_WEB_REPOS": str(self.raiz / "repos")}
        with mock.patch.dict(os.environ, entorno):
            from escaner import web
            self.web = importlib.reload(web)
        self.addCleanup(lambda: importlib.reload(self.web))

    def test_confirmacion_y_borrado(self):
        texto = self.web.vista_borrar_escaneos({"i": f"pagos/{NUEVO}"})
        self.assertIn("no se puede deshacer", texto.lower())
        self.assertIn("1 línea del historial", texto)
        self.assertIn('name="i"', texto)
        self.assertTrue((self.informes / "pagos" / NUEVO).is_dir(), "mirar la confirmación no borra nada")
        mensaje, destino = self.web.borrar_escaneos({"i": f"pagos/{NUEVO}"})
        self.assertEqual(destino, "/historial")
        self.assertIn("pagos", mensaje)
        self.assertFalse((self.informes / "pagos" / NUEVO).exists())
        self.assertTrue((self.informes / "informe_global.html").is_file(), "se rehace el informe único")

    def test_textos_segun_lo_que_hay(self):
        self.assertIn("los 2 escaneos", self.web.vista_borrar_escaneos({"r": "pagos"}))
        with self.assertRaises(self.web.prog.ErrorProgramacion):
            self.web.vista_borrar_escaneos({"r": "no-existe"})

    def test_errores_se_muestran(self):
        with self.assertRaises(self.web.prog.ErrorProgramacion):
            self.web.vista_borrar_escaneos({"r": "../config"})
        with self.assertRaises(self.web.prog.ErrorProgramacion):
            self.web.borrar_escaneos({"i": "pagos/../../x"})



class SinChoques(unittest.TestCase):
    def test_rutas_y_funciones_de_la_web_no_se_repiten(self):
        """Una ruta o una función repetida tapa a la anterior sin dar error: el botón viejo deja de andar."""
        import ast
        from collections import Counter
        for modulo in ("web.py", "web_diagramas.py"):
            arbol = ast.parse((Path(__file__).parent.parent / "escaner" / modulo).read_text())
            funciones = Counter(n.name for n in arbol.body if isinstance(n, ast.FunctionDef))
            self.assertEqual([f for f, n in funciones.items() if n > 1], [], modulo)
            for nodo in ast.walk(arbol):
                if isinstance(nodo, ast.Dict):
                    claves = Counter(k.value for k in nodo.keys if isinstance(k, ast.Constant))
                    self.assertEqual([k for k, n in claves.items() if n > 1], [], f"{modulo}, línea {nodo.lineno}")


if __name__ == "__main__":
    unittest.main()
