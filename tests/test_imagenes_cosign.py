"""Pestaña Imágenes (spec v1 §2): estado Cosign por motor, tomado de lo que verificó CI al construir el Core."""
import json
import unittest
from pathlib import Path

from omega import api, engines

ARCHIVO = Path(api.__file__).with_name("firmas_estado.json")


class Respuesta:
    def json(self, codigo, cuerpo):
        return cuerpo


class ImagenesCosign(unittest.TestCase):
    def setUp(self):
        self.assertFalse(ARCHIVO.exists(), "firmas_estado.json solo lo genera CI")
        self.addCleanup(ARCHIVO.unlink, missing_ok=True)

    def test_sin_verificacion_de_ci_queda_sin_verificar(self):
        r = api.Handler._imagenes(Respuesta(), None)
        self.assertIsNone(r["cosign_verificado_en"])
        self.assertTrue(r["images"])
        self.assertEqual({i["cosign"] for i in r["images"]}, {"sin_verificar"})

    def test_estado_por_digest(self):
        motor, imagen = sorted(engines.enabled_images().items())[0]
        ARCHIVO.write_text(json.dumps({"verificado_en": "2026-12-20T15:00:00+00:00",
                                       "imagenes": {imagen.rsplit("@", 1)[1]: "verificada"}}))
        r = api.Handler._imagenes(Respuesta(), None)
        self.assertEqual(r["cosign_verificado_en"], "2026-12-20T15:00:00+00:00")
        estados = {i["motor"]: i["cosign"] for i in r["images"]}
        self.assertEqual(estados.pop(motor), "verificada")
        self.assertEqual(set(estados.values()) or {"sin_verificar"}, {"sin_verificar"})


if __name__ == "__main__":
    unittest.main()
