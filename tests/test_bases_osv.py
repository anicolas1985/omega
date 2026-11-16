"""Descarga de las bases offline de OSV (docker/tareas/bases_osv.py) contra un servidor local que imita al de OSV."""
import http.server
import importlib.util
import io
import json
import shutil
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("bases_osv", RAIZ / "docker" / "tareas" / "bases_osv.py")
bases_osv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bases_osv)


def zip_con(*nombres: str) -> bytes:
    memoria = io.BytesIO()
    with zipfile.ZipFile(memoria, "w", zipfile.ZIP_DEFLATED) as archivo:
        for nombre in nombres:
            archivo.writestr(f"{nombre}.json", json.dumps({"id": nombre}))
    return memoria.getvalue()


class Servidor(http.server.BaseHTTPRequestHandler):
    archivos: dict[str, bytes] = {}
    errores: dict[str, int] = {}
    pedidos: list[str] = []

    def do_GET(self):  # noqa: N802
        Servidor.pedidos.append(self.path)
        contenido = Servidor.archivos.get(self.path)
        if contenido is None:
            self.send_response(Servidor.errores.get(self.path, 404))
            self.end_headers()
            return
        etag = f'"{len(contenido)}-{hash(contenido) & 0xffff}"'
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("ETag", etag)
        self.send_header("Content-Length", str(len(contenido)))
        self.end_headers()
        self.wfile.write(contenido)

    def log_message(self, *args):
        pass


class BasesOSV(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Servidor)
        threading.Thread(target=cls.http.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()

    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base, True)
        Servidor.pedidos = []
        Servidor.archivos = {"/npm/all.zip": zip_con("GHSA-1", "GHSA-2"), "/GitHub%20Actions/all.zip": zip_con("GHSA-3")}
        Servidor.errores = {"/Caido/all.zip": 500}
        self.original = (bases_osv.ORIGEN, bases_osv.ECOSISTEMAS)
        bases_osv.ORIGEN = f"http://127.0.0.1:{self.http.server_port}"
        bases_osv.ECOSISTEMAS = ("npm", "GitHub Actions", "SinBase", "Caido")
        self.addCleanup(lambda: setattr(bases_osv, "ORIGEN", self.original[0]) or setattr(bases_osv, "ECOSISTEMAS", self.original[1]))

    def correr(self) -> tuple[int, dict]:
        codigo = bases_osv.main(["bases_osv.py", str(self.base)])
        return codigo, json.loads((self.base / "estado.json").read_text())["ecosistemas"]

    def test_baja_en_la_carpeta_que_usa_osv_y_avisa_lo_que_falta(self):
        codigo, estado = self.correr()
        self.assertEqual(codigo, 1, "un ecosistema dio error: la actualización queda incompleta")
        self.assertEqual(estado["npm"]["registros"], 2)
        self.assertTrue((self.base / "osv-scalibr" / "npm" / "all.zip").is_file())
        self.assertTrue((self.base / "osv-scalibr" / "GitHub Actions" / "all.zip").is_file(), "nombre con espacio")
        self.assertFalse(estado["Caido"]["ok"])
        self.assertIn("500", estado["Caido"]["error"])
        self.assertTrue(estado["SinBase"]["ok"], "404: OSV no publica base para ese ecosistema, no es una falla")
        self.assertIs(estado["SinBase"]["publicada"], False)
        self.assertEqual(list((self.base / "osv-scalibr" / "npm").glob(".bajando-*")), [], "no quedan temporales")

    def test_que_osv_no_publique_un_ecosistema_no_corta_la_actualizacion(self):
        bases_osv.ECOSISTEMAS = ("npm", "SinBase")
        codigo, estado = self.correr()
        self.assertEqual(codigo, 0)
        self.assertIs(estado["SinBase"]["publicada"], False)
        self.assertFalse((self.base / "osv-scalibr" / "SinBase" / "all.zip").exists())

    def test_si_no_cambio_no_vuelve_a_bajar(self):
        self.correr()
        _, estado = self.correr()
        self.assertTrue(estado["npm"]["ok"])
        self.assertFalse(estado["npm"]["cambio"])

    def test_archivo_danado_no_pisa_la_copia_buena(self):
        self.correr()
        bueno = (self.base / "osv-scalibr" / "npm" / "all.zip").read_bytes()
        (self.base / "osv-scalibr" / "npm" / "all.zip.etag").unlink()  # forzar descarga
        Servidor.archivos["/npm/all.zip"] = b"esto no es un zip"
        _, estado = self.correr()
        self.assertFalse(estado["npm"]["ok"])
        self.assertIn("copia anterior", estado["npm"]["error"])
        self.assertEqual((self.base / "osv-scalibr" / "npm" / "all.zip").read_bytes(), bueno)


if __name__ == "__main__":
    unittest.main()
