import inspect
import unittest

from omega import api


class GruposDeRutas(unittest.TestCase):
    def test_todo_grupo_esta_conectado_al_despacho(self):
        # Un grupo nuevo (_get_* / _post_*) que no se agregue a do_GET / do_POST nunca recibe pedidos.
        for prefijo, despacho in (("_get_", api.Handler.do_GET), ("_post_", api.Handler.do_POST)):
            fuente = inspect.getsource(despacho)
            grupos = [n for n, _ in inspect.getmembers(api.Handler, inspect.isfunction) if n.startswith(prefijo)]
            self.assertTrue(grupos)
            for nombre in grupos:
                self.assertIn(f"self.{nombre}", fuente, nombre)

    def test_cada_grupo_devuelve_sin_atender_si_no_es_suyo(self):
        for nombre in ("_get_publico", "_get_v3", "_post_origen", "_post_administracion"):
            self.assertIn("return SIN_ATENDER", inspect.getsource(getattr(api.Handler, nombre)))


if __name__ == "__main__":
    unittest.main()
