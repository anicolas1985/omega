"""Integración corporativa sin red, credenciales ni clúster."""
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega import config, kube, secretos
from omega.web import git_source, schedules


class Corporativo(unittest.TestCase):
    def test_configuracion(self):
        for host in ("https://git.example.org", "git.example.org:443", "git.example.org/a",
                     "git.example.org?x", "*.empresa.net", "github.com", "127.0.0.1", ""):
            with self.subTest(host=host), patch.object(config, "GITLAB_HOST", host):
                self.assertIn("OMEGA_GITLAB_HOST", " ".join(config.errores("core")))
        with patch.object(config, "GITLAB_HOST", "git.example.org"):
            self.assertEqual(config.errores("core"), [])

    def test_nombres_de_plataforma(self):
        with patch.object(config, "PUBLIC_HOST", "https://otro.net/base"):
            self.assertIn("OMEGA_PUBLIC_HOST", " ".join(config.errores("core")))
        with patch.object(config, "STORAGE_CLASS", "../datos"):
            self.assertIn("OMEGA_STORAGE_CLASS", " ".join(config.errores("worker")))

    def test_cambio_de_dominio_no_reutiliza_token(self):
        info = {"repository": "https://anterior.example.org/grupo/repo"}
        with patch.object(schedules, "source_info", return_value=info), \
             patch.object(git_source, "credencial_git") as credencial, self.assertRaises(ValueError):
            schedules.latest("anterior")
        credencial.assert_not_called()

    def test_almacenamiento(self):
        with patch.object(config, "STORAGE_CLASS", "bloque-rwo"):
            self.assertEqual(kube.volume_spec("ev-123", "demo")["spec"]["storageClassName"], "bloque-rwo")

    @patch.dict(git_source.PROVIDERS, gitlab="git.example.org")
    @patch.object(git_source, "allowed_providers", return_value=["gitlab"])
    @patch.object(git_source, "build_opener")
    def test_gitlab_privado(self, build, allowed):
        url = "https://git.example.org/grupo/sub/repo"
        self.assertEqual(secretos.validar_repositorio(url + ".git"), url)
        for invalid in ("https://gitlab.com/grupo/repo", "https://git.example.org.otro.net/a/b",
                        "https://usuario@git.example.org/a/b", "http://git.example.org/a/b"):
            with self.assertRaises(ValueError):
                secretos.validar_repositorio(invalid)
            with self.assertRaises(ValueError):
                git_source.inspect_git({"provider": "gitlab", "project": invalid})
        with self.assertRaises(ValueError):
            git_source.inspect_git({"provider": "gitlab", "project": "grupo/repo"})
        build.assert_not_called()
        sha = "a" * 40
        abrir = build.return_value.open
        abrir.side_effect = [io.BytesIO(('{"id":"' + sha + '"}').encode()), io.BytesIO(b"zip")]
        info = {"repository": url, "requested_ref": "release/1"}
        # La descarga se escribe en un temporal de ROOT/inputs y se analiza con inspect_file.
        with tempfile.TemporaryDirectory() as tmp, patch.object(git_source.data, "ROOT", Path(tmp)), \
             patch.object(schedules, "source_info", return_value=info), \
             patch.object(schedules, "alias_de", return_value="git-corp-ro"), \
             patch.object(git_source, "credencial_git", return_value=("git-corp-ro", "prueba")) as token, \
             patch.object(git_source.source, "inspect_file", return_value={"input_id": "nuevo"}), \
             patch.object(git_source.data, "connect"):
            (Path(tmp) / "inputs").mkdir()
            self.assertEqual(schedules.latest("anterior"), "nuevo")
        token.assert_called_once_with("gitlab", "grupo/sub/repo", "git-corp-ro")
        base = "https://git.example.org/api/v4/projects/grupo%2Fsub%2Frepo/repository/"
        peticiones = [call.args[0] for call in abrir.call_args_list]
        self.assertEqual([r.full_url for r in peticiones],
                         [base + "commits/release%2F1", base + "archive.zip?sha=" + sha])
        for req in peticiones:
            self.assertEqual(req.get_header("Private-token"), "prueba")
