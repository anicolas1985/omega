"""Descarga de repositorios Git por bloques y mensajes del límite de tamaño."""
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from omega import api, data
from omega.errores import EntradaInvalida
from omega.web import git_source


def zip_de(**archivos):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for nombre, valor in archivos.items():
            z.writestr(nombre, valor)
    return buf.getvalue()


class Respuesta(io.BytesIO):
    """Respuesta HTTP simulada que registra cómo se la lee."""
    def __init__(self, contenido, declarar=True):
        super().__init__(contenido)
        self.headers = {"Content-Length": str(len(contenido))} if declarar else {}
        self.lecturas = []

    def read(self, n=-1):
        self.lecturas.append(n)
        return super().read(n)


class Abridor:
    def __init__(self, *respuestas):
        self.respuestas = list(respuestas)

    def open(self, pedido, timeout=0):
        return self.respuestas.pop(0)


SHA = json.dumps({"sha": "b" * 40}).encode()
PROYECTO = {"provider": "github", "project": "grupo/repo", "branch": "main", "secret_alias": "git-corp-ro"}


class DescargaGit(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.raiz = Path(self.temp.name)
        patcher = patch.object(data, "ROOT", self.raiz)
        patcher.start()
        self.addCleanup(patcher.stop)
        data.initialize()

    def importar(self, archivo, **opciones):
        abridor = Abridor(Respuesta(SHA), archivo)
        with patch.object(git_source, "build_opener", return_value=abridor), \
             patch.object(git_source, "allowed_providers", return_value=["github"]), \
             patch.object(git_source, "credencial_git", return_value=("git-corp-ro", "")):
            return git_source.inspect_git(PROYECTO, **opciones)

    def restos(self):
        return sorted(p.name for p in (self.raiz / "inputs").iterdir())

    def filas(self):
        with data.connect() as con:
            return con.execute("SELECT count(*) FROM input_revisions").fetchone()[0]

    def test_descarga_anonima_se_registra_como_anonima(self):
        abridor = Abridor(Respuesta(SHA), Respuesta(zip_de(**{"app.py": "print(1)"})))
        with patch.object(git_source, "build_opener", return_value=abridor), \
             patch.object(git_source, "allowed_providers", return_value=["github"]), \
             patch.object(git_source, "sondear", return_value=("OK", None)):
            resultado = git_source.inspect_git({k: v for k, v in PROYECTO.items() if k != "secret_alias"})
        self.assertEqual(resultado["secretAliasUsed"], "anónimo")
        with data.connect() as con:
            fila = con.execute("SELECT secret_alias FROM input_sources WHERE input_id=?", (resultado["input_id"],)).fetchone()
        self.assertEqual(fila[0], "anónimo")
        from omega.web import schedules
        self.assertIsNone(schedules.alias_de(resultado["input_id"]))

    def test_403_anonimo_por_limite_de_uso_no_dice_privado(self):
        from email.message import Message
        from urllib.error import HTTPError
        for restante, esperado in (("0", "limitó las consultas"), ("55", "privado o no existir")):
            with self.subTest(restante=restante):
                cabeceras = Message()
                cabeceras["X-RateLimit-Remaining"] = restante

                class Abre:
                    def open(self, pedido, timeout=0):
                        raise HTTPError(pedido.full_url, 403, "Forbidden", cabeceras, None)
                with patch.object(git_source, "build_opener", return_value=Abre()), \
                     patch.object(git_source, "allowed_providers", return_value=["github"]), \
                     patch.object(git_source, "sondear", return_value=("OK", None)), \
                     self.assertRaises(EntradaInvalida) as ctx:
                    git_source.inspect_git({k: v for k, v in PROYECTO.items() if k != "secret_alias"})
                self.assertIn(esperado, str(ctx.exception))

    def test_se_lee_por_bloques_y_no_se_deja_nada_temporal(self):
        archivo = Respuesta(zip_de(**{"app.py": "print(1)"}))
        resultado = self.importar(archivo)
        self.assertEqual(resultado["commit"], "b" * 40)
        self.assertTrue(archivo.lecturas, "la descarga tenía que leer la respuesta")
        # Nunca read() sin tamaño ni más de 1 MiB por lectura: no se acumula el archivo en memoria.
        self.assertTrue(all(isinstance(n, int) and 0 < n <= 1024 * 1024 for n in archivo.lecturas), archivo.lecturas)
        self.assertEqual(self.restos(), [resultado["input_id"] + ".zip"])
        self.assertEqual(self.filas(), 1)

    def test_el_archivo_guardado_es_el_descargado(self):
        contenido = zip_de(**{"app.py": "print(1)", "README.md": "demo"})
        resultado = self.importar(Respuesta(contenido))
        self.assertEqual((self.raiz / "inputs" / (resultado["input_id"] + ".zip")).read_bytes(), contenido)

    def test_tamano_declarado_sobre_el_maximo_se_rechaza_sin_descargar(self):
        archivo = Respuesta(zip_de(**{"app.py": "x" * 3000}))
        with patch.object(data, "MAX_ZIP", 1024), self.assertRaises(EntradaInvalida) as ctx:
            self.importar(archivo)
        self.assertIn("supera el máximo", str(ctx.exception))
        self.assertEqual(archivo.lecturas, [])
        self.assertEqual((self.restos(), self.filas()), ([], 0))

    def test_tamano_no_declarado_sobre_el_maximo_se_corta_y_no_guarda_nada(self):
        archivo = Respuesta(zip_de(**{"app.py": "x" * 3000}), declarar=False)
        with patch.object(data, "MAX_ZIP", 1024), self.assertRaises(EntradaInvalida) as ctx:
            self.importar(archivo)
        self.assertIn("supera el máximo", str(ctx.exception))
        self.assertEqual((self.restos(), self.filas()), ([], 0))

    def test_igual_al_maximo_se_acepta_y_un_byte_mas_se_rechaza(self):
        contenido = zip_de(**{"app.py": "print(1)"})
        with patch.object(data, "MAX_ZIP", len(contenido)):
            self.assertEqual(self.importar(Respuesta(contenido))["commit"], "b" * 40)
        with patch.object(data, "MAX_ZIP", len(contenido) - 1), self.assertRaises(EntradaInvalida):
            self.importar(Respuesta(contenido))
        self.assertEqual(self.filas(), 1)

    def test_el_mensaje_informa_el_maximo_real(self):
        self.assertIn("600 MiB", str(git_source._exceso()))


class MensajeDeTamano(unittest.TestCase):
    def test_el_servidor_informa_el_maximo_al_rechazar_por_tamano(self):
        class Falso:
            headers = {"Content-Length": str(601 * 1024 * 1024)}
            _tamano_legible = staticmethod(api.Handler._tamano_legible)
            _body_size = api.Handler._body_size
        with self.assertRaises(EntradaInvalida) as ctx:
            Falso()._body_size(600 * 1024 * 1024)
        self.assertIn("601 MiB", str(ctx.exception))
        self.assertIn("600 MiB", str(ctx.exception))

    def test_sin_content_length_sigue_siendo_invalido(self):
        class Falso:
            headers = {}
            _tamano_legible = staticmethod(api.Handler._tamano_legible)
            _body_size = api.Handler._body_size
        with self.assertRaises(EntradaInvalida) as ctx:
            Falso()._body_size(1024)
        self.assertIn("inválido", str(ctx.exception))

    def test_cuerpos_chicos_se_expresan_en_kib(self):
        self.assertEqual(api.Handler._tamano_legible(2048), "2 KiB")
        self.assertEqual(api.Handler._tamano_legible(600 * 1024 * 1024), "600 MiB")


if __name__ == "__main__":
    unittest.main()
