import subprocess
import unittest
from unittest import mock

from motores.adicionales import publicar


class Reintento(unittest.TestCase):
    def test_un_unknown_blob_aislado_no_corta_la_publicacion(self):
        fallo = subprocess.CalledProcessError(1, ["docker", "push"])
        with mock.patch.object(publicar.subprocess, "run", side_effect=[fallo, mock.Mock()]) as run, \
                mock.patch.object(publicar.time, "sleep"):
            publicar.empujar("registro/omega-v2-grype:candidate")
        self.assertEqual(run.call_count, 2)

    def test_tres_fallos_seguidos_cortan(self):
        fallo = subprocess.CalledProcessError(1, ["docker", "push"])
        with mock.patch.object(publicar.subprocess, "run", side_effect=[fallo] * 3), \
                mock.patch.object(publicar.time, "sleep"):
            with self.assertRaises(subprocess.CalledProcessError):
                publicar.empujar("registro/omega-v2-grype:candidate")


if __name__ == "__main__":
    unittest.main()
