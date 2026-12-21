import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from omega import data
from omega.errores import EntradaInvalida
from omega.web import git_source

REVISION = "c" * 40


class ClonConHistorial(unittest.TestCase):
    def clonar(self, token="", archivos=None, falla=None):
        llamadas = []

        def run(command, env, **kwargs):
            llamadas.append((command, env))
            if falla:
                raise falla
            if command[1] == "clone":
                repo = Path(command[-1])
                for name, content in (archivos or {".git/HEAD": "ref", "src/a.py": "x"}).items():
                    (repo / name).parent.mkdir(parents=True, exist_ok=True)
                    (repo / name).write_text(content)
                (repo / "enlace").symlink_to("/etc/passwd")
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as base, mock.patch.object(git_source.subprocess, "run", run), \
                mock.patch.object(git_source, "_ejecutar_git", run):
            destino = Path(base) / "entrada.zip"
            git_source._clonar("github", "org/repo", "main", REVISION, token, destino)
            with zipfile.ZipFile(destino) as z:
                return sorted(z.namelist()), llamadas

    def test_empaqueta_arbol_y_git_sin_enlaces_y_fija_el_commit(self):
        nombres, llamadas = self.clonar()
        self.assertEqual(nombres, [".git/HEAD", "src/a.py"])
        (clone, _), (checkout, _) = llamadas
        self.assertEqual(clone[:2], ["git", "clone"])
        self.assertIn("https://github.com/org/repo.git", clone)
        self.assertNotIn("--depth", clone)
        self.assertEqual(checkout[-2:], ["--detach", REVISION])

    def test_el_token_va_por_entorno_nunca_por_argumentos(self):
        token = "ghp_CANARIO"
        _, llamadas = self.clonar(token=token)
        for command, env in llamadas:
            self.assertFalse(any(token in arg for arg in command))
            self.assertNotIn("HTTPS_PROXY", env)
            config = {env["GIT_CONFIG_KEY_%d" % i]: env["GIT_CONFIG_VALUE_%d" % i] for i in range(int(env["GIT_CONFIG_COUNT"]))}
            self.assertTrue(config["http.extraHeader"].startswith("Authorization: Basic "))
            self.assertEqual(config["http.followRedirects"], "false")
            self.assertEqual(config["protocol.allow"], "never")
            self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")

    def test_errores_legibles(self):
        with self.assertRaisesRegex(EntradaInvalida, "no tiene git"):
            self.clonar(falla=FileNotFoundError())
        with self.assertRaisesRegex(EntradaInvalida, "No se pudo clonar"):
            self.clonar(falla=subprocess.TimeoutExpired("git", 1))

    def test_respeta_el_limite_de_archivos(self):
        with mock.patch.object(data, "MAX_ARCHIVOS_ZIP", 1), self.assertRaisesRegex(EntradaInvalida, "supera los 1 archivos"):
            self.clonar()


if __name__ == "__main__":
    unittest.main()
