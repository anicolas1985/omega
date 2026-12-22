"""Lo versionado (docs/api/openapi.json e inventario de datos) tiene que coincidir con lo que genera el código."""
import pathlib
import unittest

from omega import esquemas_api, openapi


def _versionado(ruta: pathlib.Path) -> str:
    return ruta.read_text(encoding="utf-8")


class DerivaDelInventario(unittest.TestCase):
    def test_la_especificacion_versionada_coincide_con_la_generada(self):
        self.assertEqual(
            _versionado(openapi.ARCHIVO_ESPECIFICACION), openapi.serializar(openapi.especificacion()),
            f"docs/api/openapi.json quedó desactualizado. Regeneralo con: {openapi.COMANDO_ESPECIFICACION} (o los tres: python3 -m omega.openapi todo)")

    def test_el_inventario_versionado_coincide_con_el_generado(self):
        self.assertEqual(
            _versionado(openapi.ARCHIVO_INVENTARIO), openapi.inventario(),
            f"docs/seguridad/inventario-datos-api.md quedó desactualizado. Regeneralo con: {openapi.COMANDO_INVENTARIO} (o los tres: python3 -m omega.openapi todo)")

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
