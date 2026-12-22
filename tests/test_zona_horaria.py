import importlib
import os
import unittest
from unittest import mock

from omega import config, reporting


class ZonaHoraria(unittest.TestCase):
    def tearDown(self):
        importlib.reload(config)
        importlib.reload(reporting)

    def recargar(self, zona):
        with mock.patch.dict(os.environ, {"OMEGA_ZONA_HORARIA": zona}):
            importlib.reload(config)
            importlib.reload(reporting)

    def test_por_defecto_es_argentina(self):
        self.recargar("America/Argentina/Buenos_Aires")
        self.assertEqual(reporting.fecha("2026-12-22T13:00:00+00:00"), "22/12/2026 10:00 (AR)")

    def test_otra_zona_sale_de_la_configuracion(self):
        self.recargar("UTC")
        self.assertEqual(reporting.fecha("2026-12-22T13:00:00+00:00"), "22/12/2026 13:00 (UTC)")

    def test_zona_desconocida_cae_en_utc_menos_3(self):
        self.recargar("No/Existe")
        self.assertEqual(reporting.fecha("2026-12-22T13:00:00+00:00"), "22/12/2026 10:00 (No/Existe)")


if __name__ == "__main__":
    unittest.main()
