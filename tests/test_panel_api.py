"""Panel de la API con Swagger UI: archivos verificados, solo lectura y solo para administradores."""
import hashlib
import json
import re
import unittest
from pathlib import Path

from omega import api

WEB = Path(api.__file__).parent / "web"
VENDOR = WEB / "vendor" / "swagger-ui"


class PanelDeLaApi(unittest.TestCase):
    def test_archivos_de_swagger_ui_sin_cambios_respecto_del_paquete_verificado(self):
        origen = json.loads((VENDOR / "ORIGEN.json").read_text())
        self.assertEqual((origen["paquete"], origen["licencia"]), ("swagger-ui-dist", "Apache-2.0"))
        presentes = {p.name for p in VENDOR.iterdir() if p.is_file()} - {"ORIGEN.json"}
        self.assertEqual(presentes, set(origen["sha256"]))
        for nombre, esperado in origen["sha256"].items():
            self.assertEqual(hashlib.sha256((VENDOR / nombre).read_bytes()).hexdigest(), esperado, nombre)
        paquete = json.loads((VENDOR / "package.json").read_text())
        self.assertEqual((paquete["name"], paquete["version"]), ("swagger-ui-dist", origen["version"]))

    def test_configuracion_de_solo_lectura_y_sin_salida(self):
        config = (WEB / "swagger.js").read_text()
        for clave in ("supportedSubmitMethods: []", "tryItOutEnabled: false", "validatorUrl: null",
                      "queryConfigEnabled: false", 'url: "/api/openapi.json"'):
            self.assertIn(clave, config)

    def test_pagina_sin_scripts_en_linea_ni_recursos_externos(self):
        pagina = (WEB / "swagger.html").read_text()
        self.assertEqual(re.findall(r"<script>", pagina), [])
        for recurso in re.findall(r'(?:src|href)="([^"]+)"', pagina):
            self.assertTrue(recurso.startswith("/v3") or recurso == "data:,", recurso)
            if recurso.startswith("/v3/") and "#" not in recurso:
                self.assertIn(recurso, api.SWAGGER, recurso)

    def test_csp_estricta_y_rutas_solo_para_admin(self):
        self.assertNotIn("unsafe", api.CSP_SWAGGER)
        self.assertIn("connect-src 'self'", api.CSP_SWAGGER)
        for ruta in api.SWAGGER:
            encontrada, _ = api.buscar("GET", ruta)
            self.assertEqual(encontrada.acceso, "ajustes", ruta)
        self.assertEqual(api.buscar("GET", "/api/openapi.json")[0].acceso, "ajustes")

    def test_la_tarjeta_de_ajustes_es_solo_para_admin(self):
        home = (WEB / "home.html").read_text()
        tarjeta = re.search(r'<div id="api-docs"[^>]*>', home).group(0)
        self.assertIn('data-perm="ajustes"', tarjeta)
        self.assertIn("hidden", tarjeta)


if __name__ == "__main__":
    unittest.main()
