"""Colecciones lógicas e importación segura masiva ZIP/TAR.GZ."""
import io
import json
import shutil
import stat
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from escaner import colecciones, importacion, repos


class ColeccionesEImportacion(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repos = self.base / "repos"
        self.config = self.base / "config"
        self.repos.mkdir()
        self.config.mkdir()

    def archivo_zip(self, archivos):
        destino = self.base / "paquete.zip"
        with zipfile.ZipFile(destino, "w") as z:
            for nombre, contenido in archivos.items():
                z.writestr(nombre, contenido)
        return destino

    def archivo_tar(self, archivos, enlaces=None):
        destino = self.base / "paquete.tar.gz"
        with tarfile.open(destino, "w:gz") as t:
            for nombre, contenido in archivos.items():
                bruto = contenido.encode() if isinstance(contenido, str) else contenido
                info = tarfile.TarInfo(nombre)
                info.size = len(bruto)
                t.addfile(info, io.BytesIO(bruto))
            for nombre in (enlaces or {}):
                info = tarfile.TarInfo(nombre)
                info.type = tarfile.SYMTYPE
                info.linkname = enlaces[nombre]
                t.addfile(info)
        return destino

    def test_multiples_colecciones_mismo_repo(self):
        (self.repos / "api-pagos").mkdir()
        a = colecciones.crear(self.config, "Homebanking")
        b = colecciones.crear(self.config, "Pagos")
        colecciones.asignar(self.config, self.repos, a, ["api-pagos"])
        colecciones.asignar(self.config, self.repos, b, ["api-pagos"])
        self.assertEqual(len(colecciones.de_repo(self.config, "api-pagos")), 2)
        self.assertEqual(len(list(self.repos.iterdir())), 1)
        colecciones.retirar_repo(self.config, "api-pagos")
        self.assertFalse(colecciones.de_repo(self.config, "api-pagos"))
        with self.assertRaises(colecciones.ErrorColeccion):
            colecciones.crear(self.config, "Homebanking")

    def test_zip_varios_evidencia_y_colisiones(self):
        ruta = self.archivo_zip({"frontend/package.json": "{}", "backend/app.py": "print(1)"})
        lista = importacion.importar(self.repos, ruta, "paquete.zip", modo="varios")
        self.assertEqual(lista, [("backend", 1), ("frontend", 1)])
        self.assertTrue((self.repos / "backend" / "app.py").is_file())
        self.assertTrue((self.repos / ".origen-backend.json").is_file())
        lista = importacion.importar(self.repos, ruta, "paquete.zip", modo="varios")
        self.assertEqual(lista, [("backend-2", 1), ("frontend-2", 1)])

    def test_tar_varios_sin_enlaces(self):
        ruta = self.archivo_tar({"frontend/src/app.js": "x", "backend/app.py": "y"},
                               {"frontend/out": "/etc/passwd"})
        lista = importacion.importar(self.repos, ruta, "paquete.tar.gz", modo="varios")
        self.assertEqual(len(lista), 2)
        self.assertFalse((self.repos / "frontend" / "out").exists())
        self.assertEqual(repos.origen_de(self.repos / "backend")["archivo"], "paquete.tar.gz")

    def test_tar_unico_sin_carpeta_extra(self):
        ruta = self.archivo_tar({"backend-main/src/app.py": "x"})
        lista = importacion.importar(self.repos, ruta, "backend-main.tar.gz", modo="uno")
        self.assertEqual(lista, [("backend-main", 1)])
        self.assertTrue((self.repos / "backend-main" / "src" / "app.py").exists())

    def test_rutas_maliciosas_no_dejan_restos(self):
        for nombre in ("../escape.txt", "/etc/passwd", "C:/tmp/x", "a/../../escape"):
            with self.subTest(nombre):
                ruta = self.archivo_tar({"frontend/a": "x", "backend/a": "x", nombre: "bad"})
                with self.assertRaises(repos.ErrorRepo):
                    importacion.importar(self.repos, ruta, "paquete.tar.gz", modo="varios")
                self.assertFalse((self.base / "escape.txt").exists())
        self.assertFalse([x for x in self.repos.iterdir() if x.name.startswith(".subiendo")])

    def test_rechaza_multirepo_ambiguo_y_archivo_suelto(self):
        for archivos in ({"solo/app.py": "x"}, {"uno/x": "x", "dos/y": "y", "README.md": "z"}):
            with self.assertRaises(repos.ErrorRepo):
                importacion.importar(self.repos, self.archivo_zip(archivos), "paquete.zip", modo="varios")

    def test_rechaza_tar_no_gzip_y_archivo_invalido(self):
        falso = self.base / "malo.tar.gz"
        falso.write_bytes(b"tar inexistente")
        with self.assertRaises(repos.ErrorRepo):
            importacion.importar(self.repos, falso, falso.name, modo="uno")
        with self.assertRaises(repos.ErrorRepo):
            importacion.importar(self.repos, falso, "paquete.exe", modo="uno")


if __name__ == "__main__":
    unittest.main()
