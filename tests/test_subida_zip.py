"""1.5.0: subir un repo como .zip desde la página Repos."""
import importlib
import io
import json
import os
import shutil
import stat
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from unittest import mock

from escaner import repos, subida


def armar_zip(destino: Path, archivos: dict, enlaces: dict | None = None, cifrado: bool = False) -> Path:
    with zipfile.ZipFile(destino, "w") as zipf:
        for nombre, contenido in archivos.items():
            info = zipfile.ZipInfo(nombre)
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            zipf.writestr(info, contenido)
        for nombre, apunta in (enlaces or {}).items():
            info = zipfile.ZipInfo(nombre)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zipf.writestr(info, apunta)
    if cifrado:  # zipfile no escribe cifrado: se prende la marca a mano en el directorio central
        datos = bytearray(destino.read_bytes())
        posicion = datos.find(b"PK\x01\x02")
        while posicion >= 0:
            datos[posicion + 8] |= 0x1
            posicion = datos.find(b"PK\x01\x02", posicion + 4)
        destino.write_bytes(bytes(datos))
    return destino


class Descomprimir(unittest.TestCase):
    def setUp(self):
        self.raiz = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.raiz, True)
        self.base = self.raiz / "repos"
        self.base.mkdir()

    def zip(self, *args, **kwargs) -> Path:
        return armar_zip(self.raiz / "subido.zip", *args, **kwargs)

    def sin_restos(self):
        self.assertEqual([p.name for p in self.base.iterdir() if p.name.startswith(".subiendo")], [])

    def test_carpeta_de_arriba_nombre_y_origen(self):
        z = self.zip({"pagos-main/app.py": "print(1)", "pagos-main/src/a.js": "x", "pagos-main/__MACOSX/b": "y"})
        nombre, archivos = repos.desde_zip(self.base, z, "", "C:\\Users\\yo\\pagos-main.zip")
        self.assertEqual((nombre, archivos), ("pagos-main", 3))
        self.assertTrue((self.base / "pagos-main" / "app.py").is_file(), "el repo es lo de adentro de la carpeta")
        origen = json.loads((self.base / ".origen-pagos-main.json").read_text())
        self.assertEqual(origen["archivo"], "pagos-main.zip")
        self.assertEqual(len(origen["sha256"]), 64)
        listado = repos.listar(self.base)
        self.assertEqual([(r.nombre, r.origen) for r in listado], [("pagos-main", "subido de pagos-main.zip")])
        self.assertEqual(repos.origen_de(self.base / "pagos-main" / "src")["archivo"], "pagos-main.zip")
        # mismo nombre otra vez: no pisa el anterior
        nombre, _ = repos.desde_zip(self.base, self.zip({"a.txt": "1"}), "pagos-main", "otro.zip")
        self.assertEqual(nombre, "pagos-main-2")
        repos.borrar(self.base, "pagos-main")
        self.assertFalse((self.base / ".origen-pagos-main.json").exists())

    def test_rutas_que_salen_de_la_carpeta(self):
        for malo in ("../fuera.txt", "a/../../fuera.txt", "/etc/passwd", "C:/x.txt"):
            with self.subTest(malo), self.assertRaises(repos.ErrorRepo):
                repos.desde_zip(self.base, self.zip({"ok.txt": "1", malo: "2"}), "x", "x.zip")
            self.assertFalse((self.raiz / "fuera.txt").exists())
            self.assertEqual(list(self.base.iterdir()), [])

    def test_enlaces_cifrados_y_repetidos(self):
        nombre, archivos = repos.desde_zip(self.base, self.zip({"a.txt": "1"}, enlaces={"link": "/etc/passwd"}), "x", "x.zip")
        self.assertEqual(archivos, 1)
        self.assertFalse((self.base / nombre / "link").exists())
        self.assertEqual(json.loads((self.base / f".origen-{nombre}.json").read_text())["salteados_enlaces"], 1)
        with self.assertRaisesRegex(repos.ErrorRepo, "cifrados"):
            repos.desde_zip(self.base, self.zip({"a.txt": "1"}, cifrado=True), "y", "y.zip")
        with zipfile.ZipFile(self.raiz / "doble.zip", "w") as zipf, self.assertWarns(UserWarning):
            zipf.writestr("a.txt", "1")
            zipf.writestr("a.txt", "2")
        with self.assertRaisesRegex(repos.ErrorRepo, "dos veces"):
            repos.desde_zip(self.base, self.raiz / "doble.zip", "z", "doble.zip")
        self.sin_restos()

    def test_limites_y_archivos_que_no_son_zip(self):
        z = self.zip({"a.txt": "x" * 5000})
        with mock.patch.object(repos, "LIMITE_DESCOMPRIMIDO", 1000), self.assertRaisesRegex(repos.ErrorRepo, "más de"):
            repos.desde_zip(self.base, z, "x", "x.zip")
        with self.assertRaisesRegex(repos.ErrorRepo, "no es un .zip"):
            (self.raiz / "falso.zip").write_text("hola")
            repos.desde_zip(self.base, self.raiz / "falso.zip", "x", "falso.zip")
        with self.assertRaisesRegex(repos.ErrorRepo, "no tiene archivos"):
            repos.desde_zip(self.base, self.zip({"__MACOSX/x": "1"}), "x", "x.zip")
        self.sin_restos()

    def test_el_zip_no_puede_mentir_el_tamanio(self):
        z = self.zip({"a.txt": "x" * 5000})
        original = zipfile.ZipFile.infolist

        def mentir(zipf):
            infos = original(zipf)
            for info in infos:
                info.file_size = 10
            return infos
        with mock.patch.object(zipfile.ZipFile, "infolist", mentir), self.assertRaises(repos.ErrorRepo):
            repos.desde_zip(self.base, z, "x", "x.zip")
        self.sin_restos()
        self.assertFalse((self.base / "x").exists())


def formulario(partes: list[tuple[str, str | None, bytes]], frontera: str = "XyZ") -> bytes:
    cuerpo = b""
    for nombre, archivo, contenido in partes:
        disposicion = f'form-data; name="{nombre}"' + (f'; filename="{archivo}"' if archivo is not None else "")
        cuerpo += f"--{frontera}\r\nContent-Disposition: {disposicion}\r\n\r\n".encode() + contenido + b"\r\n"
    return cuerpo + f"--{frontera}--\r\n".encode()


class Formulario(unittest.TestCase):
    def setUp(self):
        self.carpeta = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.carpeta, True)

    def leer(self, cuerpo: bytes, limite: int = 10_000):
        return subida.leer_formulario(io.BytesIO(cuerpo), len(cuerpo), b"XyZ", "tok", self.carpeta, limite)

    def test_lee_campos_y_archivo_por_partes(self):
        contenido = os.urandom(subida.BLOQUE * 2 + 17) + b"\r\n--XyZ-casi"  # cruza bloques y parece la frontera
        campos, guardado, original, sha = self.leer(formulario([("token", None, b"tok"), ("nombre", None, b"pagos"),
                                                                ("archivo", "C:\\x\\pagos.zip", contenido)]),
                                                     limite=len(contenido))
        self.assertEqual((campos["nombre"], original), ("pagos", "pagos.zip"))
        self.assertEqual(guardado.read_bytes(), contenido)
        import hashlib
        self.assertEqual(sha, hashlib.sha256(contenido).hexdigest())

    def test_sin_token_primero_no_escribe_nada(self):
        for partes in ([("archivo", "a.zip", b"PK"), ("token", None, b"tok")], [("token", None, b"otro"), ("archivo", "a.zip", b"PK")],
                       [("nombre", None, b"x"), ("token", None, b"tok"), ("archivo", "a.zip", b"PK")]):
            with self.subTest(partes), self.assertRaises(subida.TokenInvalido):
                self.leer(formulario(partes))
            self.assertEqual(list(self.carpeta.iterdir()), [])

    def test_cortado_o_grande_no_deja_restos(self):
        cuerpo = formulario([("token", None, b"tok"), ("archivo", "a.zip", b"x" * 500)])
        with self.assertRaisesRegex(subida.ErrorSubida, "cortado"):
            subida.leer_formulario(io.BytesIO(cuerpo[:300]), 300, b"XyZ", "tok", self.carpeta, 10_000)
        with self.assertRaisesRegex(subida.ErrorSubida, "pesa más"):
            self.leer(cuerpo, limite=100)
        with self.assertRaisesRegex(subida.ErrorSubida, "ningún archivo"):
            self.leer(formulario([("token", None, b"tok"), ("archivo", "", b"")]))
        self.assertEqual(list(self.carpeta.iterdir()), [])


class SubidaPorLaWeb(unittest.TestCase):
    def setUp(self):
        self.raiz = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.raiz, True)
        for c in ("config", "historial", "informes", "repos"):
            (self.raiz / c).mkdir()
        entorno = {"OMEGA_WEB_CONFIG": str(self.raiz / "config"), "OMEGA_WEB_HISTORIAL": str(self.raiz / "historial"),
                   "OMEGA_WEB_INFORMES": str(self.raiz / "informes"), "OMEGA_WEB_REPOS": str(self.raiz / "repos")}
        with mock.patch.dict(os.environ, entorno):
            from escaner import web
            self.web = importlib.reload(web)
        self.addCleanup(lambda: importlib.reload(self.web))
        from http.server import ThreadingHTTPServer
        self.servidor = ThreadingHTTPServer(("127.0.0.1", 0), self.web.Manejador)
        threading.Thread(target=self.servidor.serve_forever, daemon=True).start()
        self.addCleanup(self.servidor.server_close)
        self.addCleanup(self.servidor.shutdown)

    def subir(self, cuerpo: bytes):
        pedido = urllib.request.Request(f"http://127.0.0.1:{self.servidor.server_port}/repos/subir", data=cuerpo,
                                        headers={"Content-Type": "multipart/form-data; boundary=XyZ"})
        try:
            with urllib.request.urlopen(pedido) as respuesta:
                return respuesta.status, respuesta.read().decode(), respuesta.url
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode(), ""

    def test_subir_y_ver_en_la_lista(self):
        contenido = armar_zip(self.raiz / "z.zip", {"api-main/app.py": "print(1)"}).read_bytes()
        estado, html, url = self.subir(formulario([("token", None, self.web.TOKEN_FORMULARIOS.encode()),
                                                   ("nombre", None, b""), ("archivo", "api-main.zip", contenido)]))
        self.assertEqual(estado, 200)
        self.assertIn("/repos", url)
        self.assertIn("Se subió api-main", html)
        self.assertIn("subido de api-main.zip", html)
        self.assertTrue((self.raiz / "repos" / "api-main" / "app.py").is_file())
        self.assertEqual([p.name for p in (self.raiz / "repos").iterdir() if p.name.startswith(".subida")], [])

    def test_token_falso_y_zip_malo(self):
        estado, _, _ = self.subir(formulario([("token", None, b"falso"), ("archivo", "a.zip", b"PK")]))
        self.assertEqual(estado, 403)
        estado, html, _ = self.subir(formulario([("token", None, self.web.TOKEN_FORMULARIOS.encode()),
                                                 ("archivo", "a.zip", b"no soy un zip")]))
        self.assertIn("No se pudo subir el archivo: el archivo no es un .zip válido", html)
        self.assertEqual(list((self.raiz / "repos").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
