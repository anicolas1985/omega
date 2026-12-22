"""Orígenes de la spec v1 (§2A): Bitbucket, Azure DevOps y Git genérico por clon; tar y especificación OpenAPI."""
import base64
import io
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from omega import data
from omega.errores import EntradaInvalida
from omega.web import git_source, source

REVISION = "d" * 40
SPEC = b"openapi: 3.0.3\ninfo: {title: demo, version: '1'}\npaths: {}\n"


class ConDatos(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(mock.patch.object(data, "ROOT", Path(tmp.name)))
        data.initialize()
        self.tmp = Path(tmp.name)

    def tipo(self, input_id):
        with data.connect() as con:
            fila = con.execute("SELECT source_type, secret_alias FROM input_sources WHERE input_id=?", (input_id,)).fetchone()
        return tuple(fila) if fila else None


class ServidoresQueSeClonan(ConDatos):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(git_source, "allowed_providers", return_value=list(git_source.PROVIDERS)))

    def falso_git(self, llamadas):
        def run(command, env, **kwargs):
            llamadas.append((command, env))
            if command[1] == "ls-remote":
                return subprocess.CompletedProcess(command, 0, f"{REVISION}\trefs/heads/main\n", "")
            if command[1] == "clone":
                repo = Path(command[-1])
                for name in (".git/HEAD", "src/app.py"):
                    (repo / name).parent.mkdir(parents=True, exist_ok=True)
                    (repo / name).write_text("x")
            return subprocess.CompletedProcess(command, 0, "", "")
        return run

    def test_azure_devops_sin_historia_clona_superficial_y_registra_el_alias(self):
        llamadas = []
        with mock.patch.object(git_source, "credencial_git", return_value=("ado-ro", "tok")) as cred, \
                mock.patch.object(git_source.subprocess, "run", self.falso_git(llamadas)), \
                mock.patch.object(git_source, "_ejecutar_git", self.falso_git(llamadas)):
            r = git_source.inspect_git({"provider": "azure-devops-git", "secret_alias": "ado-ro", "branch": "main",
                                        "project": "https://org@dev.azure.com/org/proyecto/_git/repo"})
        cred.assert_called_once_with("azure-devops-git", "org/proyecto/_git/repo", "ado-ro")
        (ls, env), (clone, _), (checkout, _) = llamadas
        self.assertEqual(ls[-2:], ["https://dev.azure.com/org/proyecto/_git/repo", "refs/heads/main"])
        self.assertIn("--depth", clone)
        self.assertEqual(checkout[-1], REVISION)
        cabecera = next(env["GIT_CONFIG_VALUE_%d" % i] for i in range(int(env["GIT_CONFIG_COUNT"]))
                        if env["GIT_CONFIG_KEY_%d" % i] == "http.extraHeader")
        self.assertEqual(base64.b64decode(cabecera.split()[-1]).decode(), "pat:tok")
        self.assertEqual((r["source_type"], r["secretAliasUsed"], r["commit"]), ("azure-devops-git", "ado-ro", REVISION))
        self.assertEqual(self.tipo(r["input_id"]), ("azure-devops-git", "ado-ro"))

    def test_bitbucket_exige_espacio_y_repositorio(self):
        with mock.patch.object(git_source, "credencial_git", side_effect=AssertionError("no debía llegar")):
            for proyecto in ("https://bitbucket.org/solo", "https://bitbucket.org/a/b/c", "https://otro.org/a/b"):
                with self.assertRaises(EntradaInvalida):
                    git_source.inspect_git({"provider": "bitbucket", "project": proyecto, "secret_alias": "x"})
            with self.assertRaises(EntradaInvalida):
                git_source.inspect_git({"provider": "azure-devops-git", "secret_alias": "x",
                                        "project": "https://dev.azure.com/org/proyecto/repo"})
        self.assertEqual(git_source._url_clon("bitbucket", "esp/repo"), "https://bitbucket.org/esp/repo.git")

    def test_rama_que_no_existe(self):
        def run(command, env, **kwargs):
            return subprocess.CompletedProcess(command, 0, "", "")
        with mock.patch.object(git_source.subprocess, "run", run), self.assertRaisesRegex(EntradaInvalida, "no confirmó"):
            git_source._resolver("bitbucket", "esp/repo", "no-existe", "tok")

    def test_sin_historia_el_zip_no_lleva_git(self):
        llamadas = []
        with mock.patch.object(git_source.subprocess, "run", self.falso_git(llamadas)), \
                mock.patch.object(git_source, "_ejecutar_git", self.falso_git(llamadas)):
            destino = self.tmp / "e.zip"
            git_source._clonar("bitbucket", "esp/repo", "main", REVISION, "tok", destino, historia=False)
            with zipfile.ZipFile(destino) as z:
                self.assertEqual(z.namelist(), ["src/app.py"])

    def test_git_generico_solo_con_host_configurado(self):
        self.assertNotIn("git", git_source.PROVIDERS)  # OMEGA_GIT_HOST vacío en las pruebas


class OrigenesDeArchivo(ConDatos):
    def test_especificacion_openapi(self):
        archivo = self.tmp / "spec"
        archivo.write_bytes(SPEC)
        r = source.inspect_file(archivo, "application/vnd.oai.openapi")
        self.assertEqual(r["source_type"], "openapi-spec")
        self.assertEqual(self.tipo(r["input_id"]), ("openapi-spec", None))
        archivo.write_bytes(b"nombre: no soy una spec\n")
        with self.assertRaisesRegex(EntradaInvalida, "OpenAPI"):
            source.inspect_file(archivo, "application/vnd.oai.openapi")

    def test_tar_y_zip(self):
        datos = io.BytesIO()
        with tarfile.open(fileobj=datos, mode="w:gz") as t:
            info = tarfile.TarInfo("app.py"); info.size = 2
            t.addfile(info, io.BytesIO(b"x=1"[:2]))
        archivo = self.tmp / "fuente"
        archivo.write_bytes(datos.getvalue())
        r = source.inspect_file(archivo, "application/gzip")
        self.assertEqual((r["source_type"], self.tipo(r["input_id"])), ("tar", ("tar", None)))
        # La carga en memoria (source.inspect) también deja el tar registrado (otro contenido: otro input_id).
        otro = io.BytesIO()
        with tarfile.open(fileobj=otro, mode="w:gz") as t:
            info = tarfile.TarInfo("otro.py"); info.size = 2
            t.addfile(info, io.BytesIO(b"y=2"[:2]))
        self.assertEqual(self.tipo(source.inspect(otro.getvalue(), "application/gzip")["input_id"]), ("tar", None))
        z = self.tmp / "z"
        with zipfile.ZipFile(z, "w") as zz:
            zz.writestr("b.py", "y=2")
        r = source.inspect_file(z, "application/zip")
        self.assertEqual((r["source_type"], self.tipo(r["input_id"])), ("zip", None))


if __name__ == "__main__":
    unittest.main()
