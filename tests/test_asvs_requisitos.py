"""Verificación de ASVS 5.0 L1/L2: la matriz requisito por requisito es completa y coherente, y las guardias
estáticas y los controles que la matriz da por cubiertos siguen en el código."""
import ast
import csv
import re
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from collections import Counter
from pathlib import Path

from omega import api, auth, data

RAIZ = Path(__file__).resolve().parents[1]
MATRIZ = RAIZ / "docs" / "seguridad" / "asvs-l2-requisitos.csv"
# Requisitos de nivel 1 y 2 por capítulo en OWASP ASVS 5.0.0 (CSV oficial del repositorio OWASP/ASVS).
OFICIALES = {"V1": 27, "V2": 11, "V3": 19, "V4": 10, "V5": 9, "V6": 35, "V7": 18, "V8": 7, "V9": 7, "V10": 29,
             "V11": 14, "V12": 9, "V13": 13, "V14": 9, "V15": 13, "V16": 16, "V17": 7}
ESTADOS = {"Cubierto", "Parcial", "Pendiente", "No aplica", "Organizacional", "Sin verificar"}
# SQL armado en tiempo de ejecución, revisado: identificadores de listas fijas o marcadores «?» generados.
SQL_DINAMICO_REVISADO = {
    ("omega/auth.py", "update_user"), ("omega/data.py", "_fuentes_en_uso"), ("omega/data.py", "delete_evaluation"),
    ("omega/defectdojo.py", "history"), ("omega/excepciones.py", "listar"), ("omega/inteligencia.py", "detalle"),
    ("omega/migraciones.py", "agregar_columna"), ("omega/migraciones.py", "aplicar"), ("omega/respaldo.py", "verificar"),
    ("omega/web/dashboard.py", "scoped_runs"),
    # listing: solo suma filtros fijos con «?»; _transition: privada, sus llamadas pasan SET literales y valores enlazados.
    ("omega/informes_guardados.py", "listing"), ("omega/informes_guardados.py", "_transition"),
}


def filas():
    with MATRIZ.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def modulos():
    for ruta in sorted((RAIZ / "omega").rglob("*.py")):
        yield ruta.relative_to(RAIZ).as_posix(), ast.parse(ruta.read_text(encoding="utf-8"))


def nombre(nodo) -> str:
    if isinstance(nodo, ast.Attribute):
        return nombre(nodo.value) + "." + nodo.attr
    return nodo.id if isinstance(nodo, ast.Name) else ""


class Matriz(unittest.TestCase):
    def test_estan_todos_los_requisitos_l1_y_l2_una_sola_vez(self):
        ids = [f["requisito"] for f in filas()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(dict(Counter(i.split(".")[0] for i in ids)), OFICIALES)
        self.assertTrue(all(f["nivel"] in ("L1", "L2") for f in filas()))

    def test_estados_validos_con_nota_y_evidencia_que_existe(self):
        for f in filas():
            self.assertIn(f["estado"], ESTADOS, f["requisito"])
            self.assertTrue(f["nota"].strip(), f["requisito"])
            evidencia = [e for e in f["evidencia"].split(";") if e]
            if f["estado"] in ("Cubierto", "Parcial"):
                self.assertTrue(evidencia, f["requisito"] + " sin evidencia")
            for ruta in evidencia:
                self.assertTrue((RAIZ / ruta).exists(), f["requisito"] + ": " + ruta)

    def test_el_resumen_coincide_con_la_matriz(self):
        texto = (RAIZ / "docs" / "seguridad" / "asvs-l2-brechas.md").read_text(encoding="utf-8")
        for estado, n in Counter(f["estado"] for f in filas()).items():
            self.assertIn(f"| {estado} | {n} |", texto)
        for f in filas():
            if f["estado"] in ("Pendiente", "Sin verificar"):
                self.assertIn(f["requisito"], texto, "brecha sin listar")


class GuardiasEstaticas(unittest.TestCase):
    def test_sin_shell_ni_evaluacion_dinamica_ni_deserializacion_insegura(self):
        prohibidas = {"os.system", "os.popen", "eval", "exec", "pickle.load", "pickle.loads", "marshal.loads",
                      "yaml.load", "yaml.unsafe_load"}
        hallados = []
        for ruta, arbol in modulos():
            for n in ast.walk(arbol):
                if isinstance(n, ast.Call):
                    if nombre(n.func) in prohibidas:
                        hallados.append(f"{ruta}:{n.lineno} {nombre(n.func)}")
                    if any(k.arg == "shell" and getattr(k.value, "value", False) is True for k in n.keywords):
                        hallados.append(f"{ruta}:{n.lineno} shell=True")
                if isinstance(n, (ast.Import, ast.ImportFrom)):
                    modulos_importados = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""]
                    hallados += [f"{ruta}:{n.lineno} import {m}" for m in modulos_importados
                                 if m.split(".")[0] in ("xml", "pickle", "marshal", "shelve")]
        self.assertEqual(hallados, [])

    def test_sql_dinamico_solo_en_lugares_revisados(self):
        encontrados = set()
        for ruta, arbol in modulos():
            for fn in ast.walk(arbol):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for n in ast.walk(fn):
                        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                                and n.func.attr in ("execute", "executemany", "executescript")
                                and n.args and not isinstance(n.args[0], ast.Constant)):
                            encontrados.add((ruta, fn.name))
        self.assertLessEqual(encontrados, SQL_DINAMICO_REVISADO, "SQL armado en un lugar nuevo: revisarlo y sumarlo")

    def test_interfaz_sin_eval_ni_html_crudo(self):
        for ruta in (RAIZ / "omega" / "web").glob("*.js"):
            texto = ruta.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"\beval\(|new Function\(|\.innerHTML\s*=|insertAdjacentHTML|document\.write",
                                        texto), ruta.name)


class Controles(unittest.TestCase):
    def test_cookie_de_sesion_con_prefijo_host_cuando_es_segura(self):
        segura = auth.cookie_header("t", secure=True)
        self.assertTrue(segura.startswith("__Host-omega_sesion=t;"))
        self.assertIn("Secure", segura)
        self.assertIn("Path=/", segura)
        self.assertNotIn("Domain", segura)
        self.assertTrue(auth.cookie_header("t").startswith("omega_sesion=t;"))
        self.assertIn("Secure", auth.clear_cookie_header(True))
        # Con Secure, una cookie sin prefijo (que otro host del dominio podría plantar) no cuenta.
        self.assertIsNone(auth.token_from_cookie("omega_sesion=x", secure=True))
        self.assertEqual(auth.token_from_cookie("__Host-omega_sesion=x", secure=True), "x")
        self.assertEqual(auth.token_from_cookie("omega_sesion=x"), "x")

    def test_contrasenas_filtradas(self):
        self.assertGreaterEqual(len(auth.CONTRASENAS_COMUNES), 3000)
        for clave in ("Q1W2E3R4T5Y6", "1qaz2wsx3edc"):
            with self.assertRaises(auth.AuthError):
                auth._check_password(clave)

    def test_solo_get_post_y_patch(self):
        metodos = {m for m in dir(api.Handler) if m.startswith("do_")}
        self.assertEqual(metodos, {"do_GET", "do_POST", "do_PATCH"})  # TRACE y el resto responden 501

    def test_salir_limpia_cache_y_almacenamiento(self):
        with tempfile.TemporaryDirectory() as tmp:
            guardado = data.ROOT, auth.BOOTSTRAP_FILE
            data.ROOT, auth.BOOTSTRAP_FILE = Path(tmp), Path(tmp) / "sin-alta"
            servidor = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
            threading.Thread(target=servidor.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            try:
                data.initialize(); auth.initialize()
                pedido = urllib.request.Request(f"http://127.0.0.1:{servidor.server_address[1]}/api/session/logout",
                                                data=b"{}", method="POST", headers={"X-OMEGA-CSRF": "1",
                                                                                    "Content-Type": "application/json"})
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(pedido, timeout=5) as r:
                    self.assertEqual(r.headers["Clear-Site-Data"], '"cache", "storage"')
                    self.assertIn("Max-Age=0", r.headers["Set-Cookie"])
            finally:
                servidor.shutdown(); servidor.server_close()
                data.ROOT, auth.BOOTSTRAP_FILE = guardado


if __name__ == "__main__":
    unittest.main()
