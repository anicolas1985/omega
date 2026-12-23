"""Datos de versiones viejas de las pruebas curl y cache-busting de la interfaz (fix-curls-datos-heredados)."""
import json
import re
import sqlite3
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from omega import api, catalog, config, data
from omega.curls import almacen, migracion, variables

RAROS = [
    {"nombre": "R sin pasos"},
    {"nombre": "R pasos texto", "pasos": "x"},
    {"nombre": "R pasos raros", "pasos": [None, {"curl": 5}]},
    {"nombre": "R criterio texto", "pasos": [{"id": "a", "curl": "curl https://h.test/", "criterio": "estado==200"}]},
    {"nombre": "R hosts y catalogo raros", "hosts_permitidos": None, "variables": [], "catalogo": "x",
     "pasos": [{"curl": "curl https://h.test/${foo}"}]},
    [], None, "texto",
]


class MigracionConDatosViejos(unittest.TestCase):
    def setUp(self):
        self.con = sqlite3.connect(":memory:")
        self.con.row_factory = sqlite3.Row
        self.con.executescript("""
        CREATE TABLE catalog_nodes(id TEXT PRIMARY KEY, kind TEXT, name TEXT, parent_id TEXT);
        CREATE TABLE storage_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE curl_pruebas(id TEXT NOT NULL, revision INTEGER NOT NULL, objeto TEXT NOT NULL, prueba TEXT NOT NULL,
          creada TEXT NOT NULL, creada_por TEXT NOT NULL, borrada INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(id, revision));
        CREATE TABLE curl_variables(objeto TEXT NOT NULL, nombre TEXT NOT NULL, valor TEXT NOT NULL, PRIMARY KEY(objeto, nombre));
        INSERT INTO catalog_nodes VALUES('comp','component','Comp',NULL),('repo','repository','r','comp');
        INSERT INTO curl_variables VALUES('comp','foo','10.0.0.1'),('comp','ip','10.0.0.2');
        """)

    def test_filas_raras_no_impiden_migrar_y_la_valida_se_migra(self):
        for i, r in enumerate(RAROS):
            self.con.execute("INSERT INTO curl_pruebas VALUES(?,?,?,?,?,?,0)", (f"cu-r{i}", 1, "comp", json.dumps(r), "t", "x"))
        self.con.execute("INSERT INTO curl_pruebas VALUES('cu-mal',1,'comp','{no es json',  't','x',0)")
        buena = {"version": 1, "nombre": "Buena", "hosts_permitidos": ["10.0.0.2"], "variables": {"ip": ""}, "catalogo": ["ip"],
                 "pasos": [{"id": "a", "curl": "curl https://${ip}/x"}]}
        self.con.execute("INSERT INTO curl_pruebas VALUES('cu-ok',1,'comp',?,'t','x',0)", (json.dumps(buena),))
        migracion.migrar_variables_manuales(self.con)  # antes: AttributeError y el Core no arrancaba
        f = self.con.execute("SELECT revision, prueba FROM curl_pruebas WHERE id='cu-ok' ORDER BY revision DESC").fetchone()
        self.assertEqual((f["revision"], json.loads(f["prueba"])["pasos"][0]["curl"]), (2, "curl https://10.0.0.2/x"))
        self.assertIsNone(self.con.execute("SELECT 1 FROM sqlite_master WHERE name='curl_variables'").fetchone())


class ApiConDatosViejos(unittest.TestCase):
    def setUp(self):
        self.temporal = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temporal.name) / "datos"
        data.initialize()
        inst = catalog.add("institution", "Banco")
        self.repo = catalog.add("repository", "repo", catalog.add("component", "comp", catalog.add("product", "prod", inst["id"])["id"])["id"])["id"]

    def tearDown(self):
        data.ROOT = self.original
        self.temporal.cleanup()

    def test_una_fila_ilegible_no_rompe_el_listado(self):
        with data.connect() as con:
            for i, r in enumerate(RAROS):
                con.execute("INSERT INTO curl_pruebas(id,revision,objeto,prueba,creada,creada_por) VALUES(?,?,?,?,?,?)",
                            (f"cu-{i:020x}", 1, self.repo, json.dumps(r), "t", "x"))
            con.execute("INSERT INTO curl_pruebas(id,revision,objeto,prueba,creada,creada_por) VALUES('cu-roto',1,?,'{x','t','x')",
                        (self.repo,))
        filas = almacen.listar_todas()  # antes: AttributeError/TypeError → 500 en GET /api/curls y la lista quedaba vacía
        self.assertEqual(len(filas), len(RAROS) + 1)
        self.assertTrue(all(isinstance(f["prueba"], dict) and isinstance(f["secretos_requeridos"], list) for f in filas))
        self.assertEqual(variables.secretos_requeridos({"pasos": [None, "x", {"curl": "curl h '${SECRETO:mi-clave}'"}]}), {"mi-clave"})


class CacheBusting(unittest.TestCase):
    def pedir(self, base, ruta):
        with urllib.request.urlopen(base + ruta, timeout=5) as r:
            return r.read().decode()

    def test_los_archivos_de_la_interfaz_llevan_la_version(self):
        servidor = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=servidor.serve_forever, daemon=True).start()
        self.addCleanup(servidor.server_close)
        self.addCleanup(servidor.shutdown)
        base = "http://127.0.0.1:%d" % servidor.server_address[1]
        for release, esperado in (("e3626a0", "e3626a0"), ("1.2/<x>", "1.2x"), ("", "dev")):
            with patch.object(config, "RELEASE", release):
                html = self.pedir(base, "/v3")
            assets = re.findall(r'(?:src|href)="(/v3/[a-z]+\.(?:js|css))([^"]*)"', html)
            self.assertGreaterEqual(len(assets), 8)
            self.assertTrue(all(q == "?v=" + esperado for _, q in assets), assets)
            self.assertNotIn("@@RELEASE@@", html)
        # la ruta con query se sirve igual y sin caché
        with urllib.request.urlopen(base + "/v3/administracion.js?v=e3626a0", timeout=5) as r:
            self.assertEqual(r.headers["Cache-Control"], "no-store")
            self.assertIn(b"renderCurls", r.read())

    def test_ningun_asset_de_home_queda_sin_version(self):
        home = (Path(api.__file__).parent / "web" / "home.html").read_text(encoding="utf-8")
        for ruta in re.findall(r"(?:src|href)=\"(/v3/[^\"]+\.(?:js|css)[^\"]*)\"", home):
            self.assertRegex(ruta, r"\.(?:js|css)\?v=@@RELEASE@@$")


if __name__ == "__main__":
    unittest.main()
