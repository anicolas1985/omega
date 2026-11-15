import hashlib
import importlib.util
import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from escaner import envio_dd
from escaner.defectdojo import variables_importacion

RAIZ = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("descargar_release", RAIZ / "docker" / "descargar_release.py")
descargar_release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(descargar_release)


def tar_con(nombre: str, contenido: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        info = tarfile.TarInfo(nombre)
        info.size = len(contenido)
        tar.addfile(info, io.BytesIO(contenido))
    return buffer.getvalue()


class DescargaVerificada(unittest.TestCase):
    def preparar(self, suma=None, digest=None):
        paquete = tar_con("trivy", b"#!/bin/sh\necho trivy\n")
        calculada = hashlib.sha256(paquete).hexdigest()
        asset = {"name": "trivy_0.76.2_Linux-64bit.tar.gz", "browser_download_url": "https://x/asset"}
        if digest:
            asset["digest"] = digest
        respuestas = {
            "https://api.github.com/repos/aquasecurity/trivy/releases/tags/v0.76.2": json.dumps({"assets": [
                asset, {"name": "trivy_0.76.2_checksums.txt", "browser_download_url": "https://x/sumas"}]}).encode(),
            "https://x/asset": paquete,
            "https://x/sumas": f"{suma or calculada}  trivy_0.76.2_Linux-64bit.tar.gz\n".encode(),
        }
        return respuestas, calculada

    def instalar(self, respuestas, destino):
        return descargar_release.instalar("trivy", "aquasecurity/trivy", "v0.76.2", r"^trivy_[0-9.]+_Linux-64bit\.tar\.gz$",
                                          "trivy", destino, bajar=lambda url, _: respuestas[url])

    def test_instala_si_coincide(self):
        respuestas, calculada = self.preparar()
        with tempfile.TemporaryDirectory() as tmp:
            dato = self.instalar(respuestas, Path(tmp))
            self.assertEqual(dato["sha256"], calculada)
            self.assertTrue(os.access(Path(tmp) / "trivy", os.X_OK))

    def test_rechaza_checksum_distinto(self):
        respuestas, _ = self.preparar(suma="0" * 64)
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(descargar_release.ErrorDescarga):
            self.instalar(respuestas, Path(tmp))
            self.assertFalse((Path(tmp) / "trivy").exists())

    def test_rechaza_digest_de_github_distinto(self):
        respuestas, _ = self.preparar(digest="sha256:" + "1" * 64)
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(descargar_release.ErrorDescarga):
            self.instalar(respuestas, Path(tmp))

    def test_checksums_sin_linea(self):
        with self.assertRaises(descargar_release.ErrorDescarga):
            descargar_release.sha256_publicado("abc  otro.tar.gz\n", "trivy.tar.gz")


class EnvioDefectDojo(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        escaneo = self.base / "repo-demo" / "20261114T120000Z_abc1234"
        (escaneo / "defectdojo").mkdir(parents=True)
        (self.base / "repo-demo" / "ultimo.txt").write_text(escaneo.name + "\n")
        texto = variables_importacion("Pagos 'demo'", "repo-demo", "abc1234def", "main", True,
                                      datetime(2026, 11, 14, tzinfo=timezone.utc))
        (escaneo / "defectdojo" / "importar.env").write_text(texto)
        (escaneo / "defectdojo" / "hallazgos_dd.json").write_text(json.dumps({"findings": [{"title": "x"}, {"title": "y"}]}))
        self.escaneo = escaneo

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def test_lee_variables_sin_ejecutar(self):
        paquete = envio_dd.cargar_paquete(self.escaneo, {})
        self.assertEqual(paquete.variables["DD_PRODUCTO"], "Pagos 'demo'")
        self.assertEqual(paquete.variables["DD_TIPO_PRODUCTO"], "SecOps Repos")
        self.assertEqual(paquete.variables["DD_ENGAGEMENT"], "SecOps-2026-11")
        self.assertEqual(paquete.cantidad, 2)

    def test_el_entorno_pisa_los_valores_por_defecto(self):
        paquete = envio_dd.cargar_paquete(self.escaneo, {"DD_TIPO_PRODUCTO": "SecOps Repos PRUEBA"})
        datos = dict(envio_dd.campos(paquete, "PRUEBA-"))
        self.assertEqual(datos["product_type_name"], "SecOps Repos PRUEBA")
        self.assertEqual(datos["product_name"], "PRUEBA-Pagos 'demo'")
        self.assertEqual(datos["close_old_findings"], "true")
        self.assertEqual(datos["version"], "abc1234")

    def test_envia_el_ultimo_escaneo_con_el_token(self):
        llamadas = []

        def pedir(url, token, contexto, cuerpo=None, tipo=None):
            llamadas.append((url, token, cuerpo, tipo))
            return 201, "{}"

        entorno = {"DD_URL": "https://dd.ejemplo.invalid/"}
        with mock.patch.dict(os.environ, entorno, clear=True), mock.patch.object(envio_dd, "pedir", pedir):
            codigo = envio_dd.main([str(self.base), "--token-stdin"], entrada=io.StringIO("tok-123\n"))
        self.assertEqual(codigo, 0)
        url, token, cuerpo, tipo = llamadas[0]
        self.assertEqual(url, "https://dd.ejemplo.invalid/api/v2/reimport-scan/")
        self.assertEqual(token, "tok-123")
        self.assertIn(b'name="product_name"\r\n\r\nPagos \'demo\'', cuerpo)
        self.assertIn(b'filename="hallazgos_dd.json"', cuerpo)
        self.assertTrue(tipo.startswith("multipart/form-data; boundary="))

    def test_simulacro_no_envia_ni_pide_token(self):
        with mock.patch.dict(os.environ, {"DD_URL": "https://dd.ejemplo.invalid", "DD_DRY_RUN": "1"}, clear=True), \
                mock.patch.object(envio_dd, "pedir", side_effect=AssertionError("no debe enviar")):
            self.assertEqual(envio_dd.main([str(self.base), "--token-stdin"], entrada=io.StringIO("")), 0)

    def test_exige_https(self):
        with mock.patch.dict(os.environ, {"DD_URL": "http://dd.ejemplo.invalid"}, clear=True):
            self.assertEqual(envio_dd.main([str(self.base)], entrada=io.StringIO("t\n")), 2)


class TokenSoloParaLaApi(unittest.TestCase):
    def test_el_token_va_a_la_api_y_no_a_las_descargas(self):
        with tempfile.TemporaryDirectory() as tmp:
            ruta = Path(tmp) / "github_token"
            ruta.write_text("secreto\n")
            with mock.patch.object(descargar_release, "RUTA_TOKEN", ruta):
                api = descargar_release.encabezados("https://api.github.com/repos/a/b/releases/tags/v1", "x")
                descarga = descargar_release.encabezados("https://github.com/a/b/releases/download/v1/x.tar.gz", "x")
        self.assertEqual(api["Authorization"], "Bearer secreto")
        self.assertNotIn("Authorization", descarga)

    def test_sin_token_no_manda_encabezado(self):
        with mock.patch.object(descargar_release, "RUTA_TOKEN", Path("/no/existe")):
            self.assertNotIn("Authorization", descargar_release.encabezados("https://api.github.com/x", "x"))


if __name__ == "__main__":
    unittest.main()
