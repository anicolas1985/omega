"""Pruebas HTTP de colecciones y la subida masiva TAR.GZ desde Omega."""
from __future__ import annotations

import importlib
import io
import os
import tarfile
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

from escaner import colecciones


def multipart(partes, frontera="abc"):
    resultado = b""
    for nombre, archivo, valor in partes:
        cabecera = f'form-data; name="{nombre}"'
        if archivo is not None:
            cabecera += f'; filename="{archivo}"'
        resultado += (f"--{frontera}\r\nContent-Disposition: {cabecera}\r\n\r\n".encode("utf-8")
                      + valor + b"\r\n")
    return resultado + f"--{frontera}--\r\n".encode()


def tar_gz(archivos):
    salida = io.BytesIO()
    with tarfile.open(fileobj=salida, mode="w:gz") as tar:
        for nombre, texto in archivos.items():
            contenido = texto.encode()
            info = tarfile.TarInfo(nombre)
            info.size = len(contenido)
            tar.addfile(info, io.BytesIO(contenido))
    return salida.getvalue()


class WebColecciones(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.raiz = Path(self.temp.name)
        for nombre in ("repos", "config", "informes", "historial"):
            (self.raiz / nombre).mkdir()
        entorno = {
            "OMEGA_WEB_CONFIG": str(self.raiz / "config"),
            "OMEGA_WEB_REPOS": str(self.raiz / "repos"),
            "OMEGA_WEB_INFORMES": str(self.raiz / "informes"),
            "OMEGA_WEB_HISTORIAL": str(self.raiz / "historial"),
        }
        with mock.patch.dict(os.environ, entorno):
            from escaner import web
            self.web = importlib.reload(web)
        self.addCleanup(lambda: importlib.reload(self.web))
        from http.server import ThreadingHTTPServer
        self.servidor = ThreadingHTTPServer(("127.0.0.1", 0), self.web.Manejador)
        threading.Thread(target=self.servidor.serve_forever, daemon=True).start()
        self.addCleanup(self.servidor.server_close)
        self.addCleanup(self.servidor.shutdown)
        self.url = f"http://127.0.0.1:{self.servidor.server_port}"

    def post(self, ruta, datos):
        cuerpo = urllib.parse.urlencode({"token": self.web.TOKEN_FORMULARIOS, **datos}).encode()
        with urllib.request.urlopen(urllib.request.Request(self.url + ruta, data=cuerpo), timeout=10) as respuesta:
            return respuesta.read().decode()

    def upload(self, contenido, nombre, modo, grupo):
        cuerpo = multipart([
            ("token", None, self.web.TOKEN_FORMULARIOS.encode()),
            ("modo", None, modo.encode()),
            ("coleccion", None, grupo.encode()),
            ("archivo", nombre, contenido),
        ])
        headers = {"Content-Type": "multipart/form-data; boundary=abc"}
        with urllib.request.urlopen(urllib.request.Request(self.url + "/repos/subir",
                                                          data=cuerpo, headers=headers), timeout=10) as resp:
            return resp.read().decode()

    def test_crear_subir_varios_y_ver_informe(self):
        pagina = self.post("/colecciones/crear", {"nombre": "Homebanking"})
        self.assertIn("Colección creada", pagina)
        grupos = colecciones.cargar(self.raiz / "config")
        self.assertIn("homebanking", grupos)
        archivo = tar_gz({"front/package.json": "{}", "back/app.py": "print(1)"})
        pagina = self.upload(archivo, "hb.tar.gz", "varios", "homebanking")
        self.assertIn("Vista previa de la importación", pagina)
        self.assertIn("Confirmar importación", pagina)
        self.assertFalse((self.raiz / "repos" / "back").exists(), "vista previa no puede importar")
        self.assertEqual(set(grupos["homebanking"]["repos"]), set())
        previo = next((self.raiz / "repos").glob(".previa-*.json"))
        identificador = previo.name.removeprefix(".previa-").removesuffix(".json")
        confirmado = self.post("/repos/confirmar", {"id": identificador})
        self.assertIn("Se importaron 2 repositorios", confirmado)
        actual = colecciones.cargar(self.raiz / "config")
        self.assertEqual(actual["homebanking"]["repos"], ["back", "front"])
        self.assertTrue((self.raiz / "repos" / "back" / "app.py").is_file())
        informe = self.raiz / "informes" / "colecciones" / "homebanking.html"
        self.assertTrue(informe.is_file())
        self.assertIn("Informe de la colección: Homebanking", informe.read_text())
        self.assertIn("back", self.post("/colecciones/quitar", {"coleccion": "homebanking", "repo": "front"}))
        self.assertEqual(colecciones.cargar(self.raiz / "config")["homebanking"]["repos"], ["back"])

    def test_asignacion_multiple_y_borrado_no_destructivo(self):
        (self.raiz / "repos" / "api").mkdir()
        self.post("/colecciones/crear", {"nombre": "Productos"})
        self.post("/colecciones/crear", {"nombre": "Criticos"})
        self.post("/colecciones/asignar", {"coleccion": "productos", "repo": "api"})
        self.post("/colecciones/asignar", {"coleccion": "criticos", "repo": "api"})
        self.assertEqual(len(colecciones.de_repo(self.raiz / "config", "api")), 2)
        self.post("/colecciones/borrar", {"coleccion": "productos"})
        self.assertTrue((self.raiz / "repos" / "api").is_dir())
        self.assertEqual(colecciones.de_repo(self.raiz / "config", "api"), [("criticos", "Criticos")])

    def test_cancelar_y_descartar_archivo_temporal(self):
        self.post("/colecciones/crear", {"nombre": "Pruebas"})
        archivo = tar_gz({"front/app.py": "x", "back/app.py": "y"})
        pagina = self.upload(archivo, "paquete.tar.gz", "varios", "pruebas")
        self.assertIn("Vista previa", pagina)
        previo = next((self.raiz / "repos").glob(".previa-*.json"))
        identificador = previo.name.removeprefix(".previa-").removesuffix(".json")
        cancelado = self.post("/repos/cancelar", {"id": identificador})
        self.assertIn("Se descartó el archivo", cancelado)
        self.assertFalse(list((self.raiz / "repos").glob(".previa-*")))
        self.assertFalse((self.raiz / "repos" / "front").exists())

    def test_cambia_colision_entre_vista_y_confirmacion(self):
        archivo = tar_gz({"front/app.py": "x", "back/app.py": "y"})
        self.upload(archivo, "paquete.tar.gz", "varios", "")
        previo = next((self.raiz / "repos").glob(".previa-*.json"))
        identificador = previo.name.removeprefix(".previa-").removesuffix(".json")
        (self.raiz / "repos" / "front").mkdir()
        pagina = self.post("/repos/confirmar", {"id": identificador})
        self.assertIn("Cambió el destino", pagina)
        self.assertFalse((self.raiz / "repos" / "back").exists())
        self.assertTrue(previo.is_file())

    def test_tar_rechazado_no_crea_miembros(self):
        self.post("/colecciones/crear", {"nombre": "Backend"})
        malo = tar_gz({"front/a.py": "x", "back/b.py": "y", "../escape.py": "danger"})
        pagina = self.upload(malo, "malo.tar.gz", "varios", "backend")
        self.assertIn("No se pudo subir el archivo", pagina)
        self.assertEqual(colecciones.cargar(self.raiz / "config")["backend"]["repos"], [])
        self.assertFalse((self.raiz / "escape.py").exists())


if __name__ == "__main__":
    unittest.main()
