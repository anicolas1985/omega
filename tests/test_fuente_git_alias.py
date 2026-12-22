"""Fuente git* (especificación v1, §4): alias opcional de la bóveda y verificación ANTES de clonar."""
import unittest
from unittest.mock import patch

from omega import boveda
from omega.errores import EntradaInvalida
from omega.web import git_source

META = {"alias": "git-corp-ro", "kind": "git_token", "env": "omega-desa", "source_match": "git*",
        "created_at": "x", "rotated_at": None, "last_test": "OK"}


class PrecondicionGit(unittest.TestCase):
    def setUp(self):
        self.marcar = self.enterContext(patch.object(boveda, "marcar"))
        self.descargar = self.enterContext(patch.object(git_source, "build_opener",
                                                        side_effect=AssertionError("no debía descargar")))
        self.enterContext(patch.object(git_source, "allowed_providers", return_value=["github"]))

    def inspeccionar(self, **extra):
        return git_source.inspect_git({"provider": "github", "project": "org/repo", **extra})

    def test_sin_alias_y_repo_privado_pide_un_secreto(self):
        for causa in (None, "401", "404"):
            with self.subTest(causa=causa), patch.object(git_source, "sondear", return_value=("FAIL", causa)) as ls, \
                    self.assertRaisesRegex(EntradaInvalida, "hace falta un secreto.*permiso `ajustes`.*No se clonó nada"):
                self.inspeccionar()
            ls.assert_called_once_with("https://github.com/org/repo", None)

    def test_sin_alias_y_fallo_de_red_no_pide_secreto(self):
        with patch.object(git_source, "sondear", return_value=("FAIL", "conexion")), \
                self.assertRaises(EntradaInvalida) as ctx:
            self.inspeccionar()
        self.assertNotIn("secreto", str(ctx.exception))

    def test_sin_alias_repo_publico_es_anonimo(self):
        with patch.object(git_source, "sondear", return_value=("OK", None)) as ls, \
                patch.object(boveda, "valor", side_effect=AssertionError("no debía leer la bóveda")):
            self.assertEqual(git_source.credencial_git("github", "org/repo", ""), (None, None))
            self.assertEqual(git_source.credencial_git("github", "org/repo", None), (None, None))
        ls.assert_called_with("https://github.com/org/repo", None)

    def test_token_en_claro_se_rechaza(self):
        with self.assertRaisesRegex(EntradaInvalida, "bóveda"):
            self.inspeccionar(token="ghp_x", secret_alias="git-corp-ro")

    def test_alias_inexistente_o_vencido(self):
        with patch.object(boveda, "valor", side_effect=KeyError("x")), self.assertRaisesRegex(EntradaInvalida, "no existe"):
            self.inspeccionar(secret_alias="git-corp-ro")
        with patch.object(boveda, "valor", return_value=("tok", {**META, "last_test": "EXPIRED"})), \
                self.assertRaisesRegex(EntradaInvalida, "vencido"):
            self.inspeccionar(secret_alias="git-corp-ro")

    def test_verificacion_previa_fallida_no_clona_y_actualiza_last_test(self):
        with patch.object(boveda, "valor", return_value=("tok", META)), \
                patch.object(git_source, "sondear", return_value=("FAIL", "403")) as ls, \
                self.assertRaisesRegex(EntradaInvalida, "Sin permiso.*No se clonó nada"):
            self.inspeccionar(secret_alias="git-corp-ro")
        ls.assert_called_once_with("https://github.com/org/repo", "tok")
        self.marcar.assert_called_once_with("git-corp-ro", "FAIL")

    def test_verificacion_ok_devuelve_alias_y_token(self):
        with patch.object(boveda, "valor", return_value=("tok", META)), \
                patch.object(git_source, "sondear", return_value=("OK", None)):
            self.assertEqual(git_source.credencial_git("github", "org/repo", "git-corp-ro"), ("git-corp-ro", "tok"))
        self.marcar.assert_not_called()


if __name__ == "__main__":
    unittest.main()
