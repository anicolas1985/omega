"""1.5.0: informe completo en un solo archivo, rearmado de informes viejos y tapado de secretos."""
import importlib
import json
import os
import re
import shutil
import tempfile
import threading
import unittest
import urllib.request
import zipfile
from pathlib import Path
from unittest import mock

from escaner import estructura, informe_completo
from escaner.archivos import comprimir

SECRETO = "AKIAQWERTYUIOP123456"
HALLAZGOS = [
    {"tipo": "secreto", "regla": "aws-access-key", "titulo": f"AWS key ({SECRETO})", "severidad": "alta",
     "herramientas": ["trivy"], "archivo": "config/app.yml", "linea": 3, "prioridad": "P1"},
    {"tipo": "sast", "regla": "python.lang.eval", "titulo": "eval con datos de afuera", "severidad": "media",
     "herramientas": ["semgrep"], "archivo": "app/main.py", "linea": 10, "prioridad": "P3"},
]


def escaneo(raiz: Path, informe_viejo: bool = True) -> Path:
    carpeta = raiz / "pagos" / "20261116-100000_abc1234"
    (carpeta / "extra").mkdir(parents=True)
    (carpeta / "metadata.json").write_text(json.dumps({"repo": "pagos", "commit": "abc1234", "rama": "main",
                                                       "grupos": ["sca", "practicas"], "producto": "Pagos"}))
    (carpeta / "hallazgos.json").write_text(json.dumps({"hallazgos": HALLAZGOS}))
    (carpeta / "resumen.json").write_text(json.dumps({"carriles": [{"nombre": "trivy-fs", "estado": "ok", "duracion_s": 3}]}))
    (carpeta / "extra" / "fragmentos.json").write_text(json.dumps({"config/app.yml:3": {"marcada": 3, "lineas": [
        [2, "aws:"], [3, f"  access_key_id: {SECRETO}"], [4, "  region: us-east-1"]]}}))
    if informe_viejo:
        (carpeta / "informe.html").write_text("<html><body>informe viejo</body></html>")
    return carpeta


class Tapado(unittest.TestCase):
    def test_claves_a_la_vista_valores_tapados(self):
        self.assertEqual(estructura.tapar('secretProviderClass: "wrongsecrets-aws"', True), 'secretProviderClass: "wron********"')
        self.assertEqual(estructura.tapar("    volumeAttributes:", True), "    volumeAttributes:")
        self.assertEqual(estructura.tapar("GOOGLE_KEY=if_you_see_this", True), "GOOGLE_KEY=if_y********")
        self.assertEqual(estructura.tapar("hash $2b$10$AL/XPsWYU0cekug9KxIEBuSWbg", True), "hash $2b$********")
        self.assertEqual(estructura.tapar("ruta src/main/resources/application.properties:3", True),
                         "ruta src/main/resources/application.properties:3")

    def test_alrededor_del_secreto_no_se_tapa_de_mas(self):
        frag = {"marcada": 2, "lineas": [[1, "driver: secrets-store.csi.k8s.io"], [2, "token: abcdefgh12345678"],
                                         [3, "image: org/imagen-larga-de-nombre:1.2"]]}
        tapado = dict(estructura.tapar_fragmento(frag, True)["lineas"])
        self.assertEqual(tapado[1], "driver: secrets-store.csi.k8s.io")
        self.assertEqual(tapado[2], "token: abcd********")
        self.assertEqual(tapado[3], "image: org/imagen-larga-de-nombre:1.2")

    def test_un_secreto_conocido_se_tapa_tambien_en_otras_lineas(self):
        raiz = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, raiz, True)
        (raiz / "a.yml").write_text(f'clave: "{SECRETO}"\notra: x\neco {SECRETO}\n')
        from escaner.modelo import Hallazgo
        hs = [Hallazgo(tipo="secreto", regla="r", titulo="t", severidad="alta", herramientas=("x",), archivo="a.yml", linea=1),
              Hallazgo(tipo="sast", regla="s", titulo="t", severidad="media", herramientas=("y",), archivo="a.yml", linea=3)]
        self.assertNotIn(SECRETO, json.dumps(estructura.fragmentos(raiz, hs)))


class Informe(unittest.TestCase):
    def setUp(self):
        self.raiz = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.raiz, True)

    def test_un_solo_archivo_completo_y_sin_nada_de_afuera(self):
        carpeta = escaneo(self.raiz)
        html = informe_completo.armar(carpeta)
        for seccion in ("resumen", "primeros", "hallazgos", "diagramas", "datos-sensibles", "cripto", "practicas",
                        "contrato", "herramientas", "fuentes"):
            self.assertIn(f'<section class="seccion" id="{seccion}"', html)
        self.assertIn("Producto <b>Pagos</b>", html)
        self.assertIn("eval con datos de afuera", html)
        self.assertNotIn(SECRETO, html, "ni en el título ni en el fragmento")
        self.assertIsNone(re.search(r'(?:src|href)="(?:https?:)?//', html), "no carga nada de afuera")
        self.assertIn('content="default-src \'none\'', html)

    def test_rearma_el_viejo_y_su_zip_al_abrirlo(self):
        carpeta = escaneo(self.raiz)
        comprimir(carpeta, carpeta.with_name(carpeta.name + ".zip"))
        self.assertFalse(informe_completo.es_actual(carpeta / "informe.html"))
        entorno = {"OMEGA_WEB_CONFIG": str(self.raiz), "OMEGA_WEB_HISTORIAL": str(self.raiz), "OMEGA_WEB_INFORMES": str(self.raiz),
                   "OMEGA_WEB_REPOS": str(self.raiz)}
        with mock.patch.dict(os.environ, entorno):
            from escaner import web
            web = importlib.reload(web)
        self.addCleanup(lambda: importlib.reload(web))
        from http.server import ThreadingHTTPServer
        servidor = ThreadingHTTPServer(("127.0.0.1", 0), web.Manejador)
        threading.Thread(target=servidor.serve_forever, daemon=True).start()
        self.addCleanup(servidor.server_close)
        self.addCleanup(servidor.shutdown)
        base = f"http://127.0.0.1:{servidor.server_port}/ver/informes/pagos/20261116-100000_abc1234"
        with urllib.request.urlopen(base + ".zip") as respuesta:  # bajar el .zip sin abrir antes el informe
            (self.raiz / "bajado.zip").write_bytes(respuesta.read())
        with zipfile.ZipFile(self.raiz / "bajado.zip") as zipf:
            self.assertIn('name="omega-informe"', zipf.read("20261116-100000_abc1234/informe.html").decode())
        self.assertTrue(informe_completo.es_actual(carpeta / "informe.html"))
        with urllib.request.urlopen(base + "/informe.html?descargar=1") as respuesta:
            self.assertEqual(respuesta.headers["Content-Disposition"],
                             'attachment; filename="informe-pagos-20261116-100000.html"')
            self.assertEqual(respuesta.headers["Content-Security-Policy"], "sandbox allow-scripts")


if __name__ == "__main__":
    unittest.main()
