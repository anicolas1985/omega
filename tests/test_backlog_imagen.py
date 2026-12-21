import unittest
from unittest.mock import patch

from omega import engines
from omega.web import backlog, deteccion


class BacklogImagenTest(unittest.TestCase):
    def test_sin_archivo_de_imagen_no_es_brecha(self):
        rutas = ["App.cs", "Dockerfile", ".gitlab-ci.yml"]
        perfil = deteccion.detectar(rutas, {})
        with patch.object(engines, "enabled_names", return_value=[]):
            self.assertEqual(backlog.missing(perfil, rutas, {"image"}), [])

    def test_imagen_presente_sin_motor_indica_el_artefacto(self):
        rutas = ["App.cs", "build/omega-imagen.tar"]
        perfil = deteccion.detectar(rutas, {})
        with patch.object(engines, "enabled_names", return_value=[]):
            self.assertEqual(backlog.missing(perfil, rutas, {"image"}),
                             [("Imagen", "Imagen OCI/Docker (omega-imagen.tar)")])
        with patch.object(engines, "enabled_names", return_value=["trivy-image"]):
            self.assertEqual(backlog.missing(perfil, rutas, {"image"}), [])
