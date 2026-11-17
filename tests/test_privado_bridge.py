"""Pruebas del puente Privado: salida sin valores PII, rutas seguras y deduplicación."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from escaner import privado_bridge
from escaner.dedupe import deduplicar
from escaner.errores import SalidaIlegible, ErrorConfiguracion
from escaner.modelo import Hallazgo


def informe_raw():
    return {
        "sources": [{"id": "correo@example.com", "name": "Correo PII original"}],
        "dataFlow": {
            "third_parties": [{
                "sourceId": "correo@example.com",
                "sinks": [{"id": "https://externo.example.com/?token=topsecret", "name": "Tercero",
                           "paths": [{"pathId": "sensitive-secret",
                                      "path": [{"fileName": "/app/code/src/demo.py",
                                                "lineNumber": 9, "sample": "correo@example.com",
                                                "excerpt": "password=supersecreto"}]}]}]}],
            "leakages": [{
                "sourceId": "correo@example.com",
                "sinks": [{"id": "log-sink", "paths": [
                    {"pathId": "log1", "path": [
                        {"fileName": "/etc/passwd", "lineNumber": 1,
                         "excerpt": "supersecreto"}]}]}]}],
            "storages": [],
            "internal_apis": [],
            "miscellaneous": [],
        },
        "violations": [{"policyDetails": {"description": "password=supersecreto"}}],
    }


class TestPrivadoBridge(unittest.TestCase):
    def test_no_persistir_identificadores_valores_snippets_ni_endpoints(self):
        limpio = privado_bridge.sanear(informe_raw())
        txt = json.dumps(limpio)
        for valor in ["correo@example.com", "supersecreto", "topsecret", "externo.example.com", "/etc/passwd", "sensitive-secret"]:
            self.assertNotIn(valor, txt)
        self.assertEqual(len(limpio["resultados"]), 2)
        self.assertEqual(limpio["resultados"][0]["archivo"], "src/demo.py")
        self.assertEqual(limpio["resultados"][0]["linea"], 9)
        self.assertTrue(limpio["sin_ubicacion"])

    def test_la_inferencia_no_equivale_a_fuga_confirmada(self):
        h = privado_bridge.normalizar(privado_bridge.sanear(informe_raw()), "")
        self.assertEqual({x.tipo for x in h}, {"privacidad"})
        self.assertEqual({x.severidad for x in h}, {"info"})
        self.assertTrue(all(x.titulo.startswith("Posible flujo") for x in h))
        self.assertTrue(all(x.herramientas == ("privado-oss",) for x in h))

    def test_deduplicacion_se_conserva_entre_importaciones(self):
        bruto = informe_raw()
        bruto["dataFlow"]["third_parties"].append(bruto["dataFlow"]["third_parties"][0])
        lista = privado_bridge.normalizar(privado_bridge.sanear(bruto), "")
        self.assertEqual(len(lista), 2)
        self.assertEqual(len(deduplicar(lista + lista)), 2)

    def test_huella_estable_si_cambia_pathid(self):
        original = informe_raw()
        h1 = privado_bridge.normalizar(privado_bridge.sanear(original), "")
        original["dataFlow"]["third_parties"][0]["sinks"][0]["paths"][0]["pathId"] = "otro-id-aleatorio"
        h2 = privado_bridge.normalizar(privado_bridge.sanear(original), "")
        self.assertEqual(h1[0].regla, h2[0].regla)

    def test_rutas_rechazadas(self):
        for valor in ["/etc/passwd", "../otros/clave", "C:/secretos", "src/../secretos", "a\nb"]:
            with self.subTest(ruta=valor):
                self.assertEqual(privado_bridge._ruta(valor), "")
        self.assertEqual(privado_bridge._ruta("/app/code/src/demo.py"), "src/demo.py")

    def test_esquemas_incorrectos_no_generan_falsos_vacios(self):
        for dato in ({}, {"dataFlow": []}, {"dataFlow": {"leakages": {}}}):
            with self.subTest(dato=dato):
                with self.assertRaises(SalidaIlegible):
                    privado_bridge.sanear(dato)
        with self.assertRaises(SalidaIlegible):
            privado_bridge.normalizar({"version": 1, "resultados": [
                {"tipo": "third_parties", "id": "A"*20, "archivo": "", "linea": 1}]}, "")

    def test_limitar_cantidad(self):
        bruto = informe_raw()
        bruto["dataFlow"]["third_parties"][0]["sinks"][0]["paths"] *= 4
        with patch.object(privado_bridge, "MAX_FLUJOS", 2):
            salida = privado_bridge.sanear(bruto)
        self.assertTrue(salida["truncado"])

    def test_ultimo_escaneo_misma_identidad_y_sin_symlinks(self):
        with tempfile.TemporaryDirectory() as carpeta:
            base = Path(carpeta)
            repo = base / "backend"
            escaneo = repo / "20261117-120000_abcdef0"
            escaneo.mkdir(parents=True)
            (repo / "ultimo.txt").write_text(escaneo.name)
            (escaneo / "metadata.json").write_text(json.dumps({"repo": "backend"}))
            self.assertEqual(privado_bridge._escaneo(base, "backend", escaneo.name), escaneo)
            with self.assertRaises(ErrorConfiguracion):
                privado_bridge._escaneo(base, "backend", "20261117-110000_abcdef0")
            with self.assertRaises(ErrorConfiguracion):
                privado_bridge._escaneo(base, "../backend")
            (repo / "ultimo.txt").unlink()
            with self.assertRaises(ErrorConfiguracion):
                privado_bridge._escaneo(base, "backend")

    def test_importar_no_guarda_json_crudo_ni_depende_de_socket_docker(self):
        with tempfile.TemporaryDirectory() as carpeta:
            base = Path(carpeta)
            escaneo = base / "backend" / "20261117-120000_abcdef0"
            escaneo.mkdir(parents=True)
            (escaneo.parent / "ultimo.txt").write_text(escaneo.name)
            (escaneo / "metadata.json").write_text('{"repo":"backend"}')
            (escaneo / "resumen.json").write_text('{"carriles":[]}')
            bruto = json.dumps(informe_raw()).encode()
            with patch.object(privado_bridge, "procesar_escaneo") as proceso, \
                 patch.object(privado_bridge, "generar_consolidado"), \
                 patch.object(privado_bridge, "instalacion_actual"):
                salida = privado_bridge.importar(base, "backend", escaneo.name, bruto)
            self.assertEqual(salida["flujos"], 2)
            self.assertEqual(salida["estado"], "parcial")
            saneado = (escaneo / "privado-oss.json").read_text()
            self.assertNotIn("supersecreto", saneado)
            self.assertNotIn("correo@example.com", saneado)
            self.assertNotIn("topsecret", saneado)
            resumen = json.loads((escaneo / "resumen.json").read_text())
            self.assertEqual(resumen["carriles"][0]["nombre"], "privado-oss")
            self.assertEqual(resumen["carriles"][0]["estado"], "parcial")
            self.assertEqual(proceso.call_count, 1)


if __name__ == "__main__":
    unittest.main()
