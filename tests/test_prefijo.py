"""Soporte opcional de OMEGA_PREFIJO (overlay corporativo que comparte host). Prod y desa no lo configuran."""
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from omega import api, config


class PrefijoTest(unittest.TestCase):
    def test_sin_prefijo_no_cambia_nada(self):
        with patch.object(config, "PREFIJO", ""):
            self.assertEqual(api.con_prefijo("/v3"), "/v3")
            self.assertEqual(api.con_prefijo(b'fetch("/api/x")'), b'fetch("/api/x")')

    def test_rutas_propias_llevan_el_prefijo(self):
        with patch.object(config, "PREFIJO", "/desa/omega"):
            self.assertEqual(api.con_prefijo("/v3"), "/desa/omega/v3")
            self.assertEqual(api.con_prefijo("https://login.microsoftonline.com/x"), "https://login.microsoftonline.com/x")
            html = b'<link href="/v3/style.css"><a href="/api/oidc/login">x</a>' + b"api(`/api/v3/x`);'/salud';\"/apis\";\"/v3x\""
            self.assertEqual(api.con_prefijo(html),
                             b'<link href="/desa/omega/v3/style.css"><a href="/desa/omega/api/oidc/login">x</a>'
                             b"api(`/desa/omega/api/v3/x`);'/desa/omega/salud';\"/apis\";\"/v3x\"")

    def test_el_contrato_openapi_apunta_al_entorno(self):
        from omega import openapi
        self.addCleanup(openapi.especificacion.cache_clear)  # se calcula una vez por proceso, con el prefijo de arranque
        for prefijo, base in (("/desa/omega", "/desa/omega/"), ("", "/")):
            openapi.especificacion.cache_clear()
            with patch.object(config, "PREFIJO", prefijo):
                self.assertEqual(openapi.especificacion()["servers"][0]["url"], base)

    def test_el_core_atiende_con_y_sin_prefijo(self):
        servidor = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=servidor.serve_forever, daemon=True).start()
        self.addCleanup(servidor.server_close)
        self.addCleanup(servidor.shutdown)
        base = "http://127.0.0.1:%d" % servidor.server_address[1]
        with patch.object(config, "PREFIJO", "/desa/omega"):
            for ruta in ("/desa/omega", "/desa/omega/v3", "/v3"):
                with urllib.request.urlopen(base + ruta, timeout=5) as r:
                    self.assertIn(b'href="/desa/omega/v3/style.css?v=', r.read())
            with urllib.request.urlopen(base + "/desa/omega/v3/app.js", timeout=5) as r:
                self.assertIn(b'"/desa/omega/api/session"', r.read())


if __name__ == "__main__":
    unittest.main()
