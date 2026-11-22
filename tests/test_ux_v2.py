"""Contratos de UX v2: métricas sin ficción, navegación y seguridad de HTML."""
from __future__ import annotations

import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from escaner.consolidado import Producto
from escaner import ux_v2


def corrida(repo: str, rel: str = "repo/20261122_abcd", estado: str = "ok") -> dict:
    return {"repo": repo, "informe": rel, "resultado": estado,
            "motivo": "único", "inicio": "2026-11-22T12:00:00+00:00"}


def resumen(p0: int = 1, p1: int = 0, parcial: bool = False) -> dict:
    return {
        "conteo": {"P0": p0, "P1": p1, "P2": 0, "P3": 0, "P4": 0},
        "hallazgos": [
            {"prioridad": "P0", "titulo": "Regla de prueba", "regla": "RULE-1",
             "archivo": "src/foo.py"}
        ] if p0 else [],
        "carriles": [{"nombre": "semgrep", "estado": "fallo" if parcial else "ok"}],
        "meta": {"repo": "repo", "commit": "abcd"},
    }


class DatosReales(unittest.TestCase):
    def test_cero_datos_no_inventa_cobertura_ni_valores(self):
        datos = ux_v2.preparar_datos([], [], lambda _: None)
        pagina = ux_v2.renderizar(datos)
        self.assertIn("Sin distribución disponible", pagina)
        self.assertIn("Cobertura sin base", pagina)
        self.assertIn("—", pagina)
        self.assertNotIn("88 %", pagina)
        self.assertNotIn("47", pagina)
        self.assertNotIn('style="', pagina)

    def test_ultima_fotografia_por_repositorio_y_pendientes(self):
        corridas = [
            corrida("repo-a", "repo-a/nueva"),
            corrida("repo-a", "repo-a/vieja"),
            corrida("repo-b", "repo-b/unica"),
        ]
        def carga(rel):
            return {"repo-a/nueva": resumen(p0=2), "repo-a/vieja": resumen(p0=99),
                    "repo-b/unica": resumen(p0=3, parcial=True)}[rel]
        datos = ux_v2.preparar_datos(corridas, ["repo-a", "repo-b", "sin-scan"], carga)
        self.assertEqual(datos["conteo"]["P0"], 5)
        self.assertEqual(len(datos["fotos"]), 2)
        self.assertEqual(datos["pendientes"], ["sin-scan"])
        self.assertEqual(datos["completas"], 1)
        self.assertEqual(len(datos["parciales"]), 1)

    def test_falla_actual_no_oculta_que_fotografia_anterior_es_vieja(self):
        corridas = [
            corrida("repo", "", "fallo"),
            corrida("repo", "repo/foto-vieja", "ok"),
        ]
        datos = ux_v2.preparar_datos(corridas, ["repo"], lambda _: resumen())
        self.assertEqual(len(datos["fallos"]), 1)
        self.assertEqual(len(datos["fotos"]), 1)
        self.assertIn("última corrida no exitosa", ux_v2.renderizar(datos))

    def test_no_infiere_producto_desde_nombre_de_repo(self):
        datos = ux_v2.preparar_datos([corrida("repo-x")], ["repo-x"], lambda _: resumen())
        self.assertIsNone(datos["fotos"]["repo-x"]["producto"])
        self.assertIn("Sin asignar a producto", ux_v2.renderizar(datos, "productos"))

    def test_mapeo_producto_explicitamente_declarado(self):
        datos = ux_v2.preparar_datos(
            [corrida("repo-a")], ["repo-a"], lambda _: resumen(),
            {"repo-a": Producto("Producto Digital A", "Equipo propietario")})
        self.assertEqual(datos["fotos"]["repo-a"]["producto"], "Producto Digital A")
        self.assertIn("Producto Digital A", ux_v2.renderizar(datos, "productos"))

    def test_sanea_cadenas_no_confiables_de_reportes_y_busqueda(self):
        datos = ux_v2.preparar_datos(
            [corrida("<script>alert(1)</script>")], ["<script>alert(1)</script>"],
            lambda _: {"conteo": {"P0": 1},
                       "hallazgos": [{"prioridad": "P0", "titulo": "<img src=x onerror=alert(1)>",
                                     "archivo": "f.py", "regla": "foo"}],
                       "carriles": [{"nombre": "semgrep", "estado": "ok"}]})
        pagina = ux_v2.renderizar(datos, "hallazgos", {"q": "<script>"})
        self.assertNotIn("<script>alert(1)</script>", pagina)
        self.assertNotIn("<img src=x", pagina)
        self.assertIn("&lt;img", ux_v2.renderizar(datos, "hallazgos"))
        self.assertNotIn('value="<script>"', pagina)

    def test_filtros_navegables(self):
        datos = ux_v2.preparar_datos([corrida("repo")], ["repo"], lambda _: resumen())
        pagina = ux_v2.renderizar(datos, "hallazgos", {"p": "P0", "q": "foo"})
        self.assertIn('action="/v2/hallazgos"', pagina)
        self.assertIn('option value="P0" selected', pagina)
        self.assertIn("Evidencia", pagina)
        self.assertNotIn("No hay hallazgos para los filtros", pagina)
        sin_resultados = ux_v2.renderizar(datos, "hallazgos", {"q": "inexistente"})
        self.assertIn("No hay hallazgos para los filtros", sin_resultados)

    def test_pantallas_y_enlaces(self):
        datos = ux_v2.preparar_datos([corrida("repo")], ["repo"], lambda _: resumen())
        for seccion in ux_v2.SECCIONES:
            with self.subTest(seccion=seccion):
                pagina = ux_v2.renderizar(datos, seccion, version="1.5.6")
                self.assertIn(f'<title>{ux_v2.SECCIONES[seccion][0]} · OMEGA v2</title>', pagina)
                self.assertIn('href="/v2/estilo.css"', pagina)
                self.assertIn('aria-current="page"', pagina)
                self.assertIn("Origen: 1.5.6", pagina)
        self.assertIn("Todavía no implementado", ux_v2.renderizar(datos, "aprobaciones"))
        self.assertIn("Todavía no implementado", ux_v2.renderizar(datos, "publicaciones"))

    def test_rechaza_vista_no_registrada(self):
        datos = ux_v2.preparar_datos([], [], lambda _: None)
        with self.assertRaises(ValueError):
            ux_v2.renderizar(datos, "seccion-fantasma")


class RutasHTTP(unittest.TestCase):
    def test_rutas_v2_no_modifican_web_original_y_csp(self):
        from escaner import web
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for n in ("config", "informes", "historial", "repos"):
                (tmp / n).mkdir()
            with mock.patch.object(web, "CONFIG", tmp / "config"), \
                 mock.patch.object(web, "INFORMES", tmp / "informes"), \
                 mock.patch.object(web, "HISTORIAL", tmp / "historial"), \
                 mock.patch.object(web, "REPOS", tmp / "repos"):
                server = ThreadingHTTPServer(("127.0.0.1", 0), web.Manejador)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    port = server.server_address[1]
                    def abrir(path):
                        return urllib.request.urlopen(
                            f"http://127.0.0.1:{port}{path}", timeout=4)
                    with abrir("/v2") as r:
                        self.assertEqual(r.status, 200)
                        html = r.read().decode()
                        self.assertIn("Panel de Seguridad", html)
                        self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
                    with abrir("/v2/estilo.css") as r:
                        self.assertIn(b".grid-kpis", r.read())
                        self.assertIn("text/css", r.headers["Content-Type"])
                    with abrir("/v2/evaluaciones") as r:
                        self.assertIn(b"Evaluaciones", r.read())
                    with abrir("/salud") as r:
                        self.assertEqual(r.status, 200)
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
