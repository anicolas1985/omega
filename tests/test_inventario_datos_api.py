"""El inventario de datos y la especificación salen del código. Los archivos versionados los regenera `publicar` (#444)."""
import json
import pathlib
import unittest

from omega import esquemas_api, openapi


class DerivaDelInventario(unittest.TestCase):
    def test_la_especificacion_generada_es_json_valido_y_estable(self):
        texto = openapi.serializar(openapi.especificacion())
        self.assertEqual(json.loads(texto)["openapi"], openapi.especificacion()["openapi"])
        self.assertEqual(texto, openapi.serializar(openapi.especificacion()))

    def test_los_archivos_versionados_no_son_fuente_de_la_api(self):
        # El Core arma /api/openapi.json en memoria: borrar el archivo versionado no cambia lo que sirve.
        origen = (pathlib.Path(openapi.__file__).parent / "api.py").read_text(encoding="utf-8")
        self.assertNotIn("ARCHIVO_ESPECIFICACION", origen)

    def test_la_generacion_es_deterministica(self):
        self.assertEqual(openapi.inventario(), openapi.inventario())

    def test_el_inventario_lista_cada_operacion(self):
        texto = openapi.inventario()
        for camino, metodos in openapi.especificacion()["paths"].items():
            for metodo in metodos:
                self.assertIn(f"### `{metodo.upper()} {camino}`", texto)

    def test_el_inventario_menciona_exentas_y_enlaza_el_de_la_base(self):
        texto = openapi.inventario()
        for metodo, camino in esquemas_api.EXENTAS:
            self.assertIn(f"`{metodo} {camino}`", texto)
        self.assertIn("inventario-datos-bd.md", texto)

    def test_el_mensaje_de_deriva_nombra_el_comando(self):
        self.assertIn("python3 -m omega.openapi", openapi.COMANDO_INVENTARIO)
        self.assertIn("python3 -m omega.openapi", openapi.COMANDO_ESPECIFICACION)


if __name__ == "__main__":
    unittest.main()
