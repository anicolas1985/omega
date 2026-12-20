import io
import json
import unittest
import urllib.error
from unittest.mock import patch

from omega import promocion
from omega.errores import EntradaInvalida

PR = {"number": 7, "title": "pass to main", "html_url": "https://github.com/o/r/pull/7", "draft": False,
      "created_at": "2026-12-20T00:00:00Z", "user": {"login": "gaby"}}


class Opener:
    """Responde en orden; cada respuesta es un objeto JSON o un (código, texto) de error."""
    def __init__(self, *respuestas):
        self.respuestas, self.pedidos = list(respuestas), []

    def open(self, req, timeout):
        self.pedidos.append(req)
        r = self.respuestas.pop(0)
        if isinstance(r, tuple):
            raise urllib.error.HTTPError(req.full_url, r[0], "x", {}, io.BytesIO(r[1].encode()))
        return io.BytesIO(json.dumps(r).encode())


@patch("omega.config.PROMOCION_REPO", "o/r")
@patch("omega.config.PROMOCION_ALIAS", "gh")
@patch("omega.boveda.valor", return_value=("tok", {}))
class Promocion(unittest.TestCase):
    def test_lista_solo_desa_hacia_main_con_el_token_de_la_boveda(self, _):
        op = Opener([PR])
        self.assertEqual(promocion.listar(op)[0]["url"], PR["html_url"])
        self.assertIn("base=main&head=o:desa", op.pedidos[0].full_url)
        self.assertEqual(op.pedidos[0].get_header("Authorization"), "Bearer tok")

    def test_abrir_devuelve_el_abierto_sin_crear_otro(self, _):
        op = Opener([PR])
        self.assertEqual(promocion.abrir("admin", op), {"creado": False, "pr": promocion._fila(PR)})
        self.assertEqual(len(op.pedidos), 1)

    @patch("omega.auth.audit")
    def test_abrir_crea_y_audita_sin_fusionar(self, audit, _):
        op = Opener([], PR)
        self.assertTrue(promocion.abrir("admin", op)["creado"])
        cuerpo = json.loads(op.pedidos[1].data)
        self.assertEqual((cuerpo["head"], cuerpo["base"]), ("desa", "main"))
        self.assertEqual(len(op.pedidos), 2)  # ni merge ni auto-merge
        audit.assert_called_once()

    def test_sin_cambios_es_entrada_invalida(self, _):
        with self.assertRaises(EntradaInvalida):
            promocion.abrir("admin", Opener([], (422, "No commits between main and desa")))

    def test_ya_existe_devuelve_el_abierto(self, _):
        self.assertFalse(promocion.abrir("admin", Opener([], (422, "A pull request already exists"), [PR]))["creado"])

    def test_error_de_github_es_tecnico(self, _):
        with self.assertRaises(promocion.SinPromocion):
            promocion.listar(Opener((401, "Bad credentials")))

    def test_alias_inexistente_es_tecnico(self, valor):
        valor.side_effect = KeyError("gh")
        with self.assertRaises(promocion.SinPromocion):
            promocion.listar(Opener())


class SinConfigurar(unittest.TestCase):
    def test_sin_repo_no_pide_nada(self):
        with patch("omega.config.PROMOCION_REPO", ""), self.assertRaises(promocion.SinPromocion):
            promocion.listar(Opener())


if __name__ == "__main__":
    unittest.main()
