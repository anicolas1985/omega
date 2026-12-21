"""La conexión a un destino tiene un tope total: DNS lento y hosts con varias direcciones inalcanzables."""
import time
import unittest
from unittest.mock import patch

from omega import destinos


def _info(ip):
    return (2, 1, 6, "", (ip, 80))


class EsperaDeConexionTest(unittest.TestCase):
    def test_varias_direcciones_inalcanzables_comparten_un_solo_tope(self):
        infos = [_info(f"8.8.8.{n}") for n in range(1, 9)]

        def conexion_colgada(direccion, timeout, source_address=None):
            time.sleep(timeout)
            raise TimeoutError("sin respuesta")

        with patch("socket.getaddrinfo", return_value=infos), \
                patch("socket.create_connection", side_effect=conexion_colgada):
            inicio = time.monotonic()
            with self.assertRaises(OSError):
                destinos._conectar(("varias.ejemplo.test", 80), 0.5)
            self.assertLess(time.monotonic() - inicio, 1.2)  # antes: 8 x 0.5 s

    def test_la_resolucion_dns_lenta_corta_en_el_tope(self):
        def dns_lento(*a, **k):
            time.sleep(3)
            return [_info("8.8.8.8")]

        with patch("socket.getaddrinfo", side_effect=dns_lento):
            inicio = time.monotonic()
            with self.assertRaises(TimeoutError):
                destinos._conectar(("lento.ejemplo.test", 80), 0.3)
            self.assertLess(time.monotonic() - inicio, 1.5)

    def test_sin_tope_numerico_se_comporta_como_antes(self):
        with patch("socket.getaddrinfo", return_value=[_info("8.8.8.8")]), \
                patch("socket.create_connection", return_value="socket") as conectar:
            self.assertEqual(destinos._conectar(("ok.ejemplo.test", 80)), "socket")
            self.assertIs(conectar.call_args.args[1], destinos.socket._GLOBAL_DEFAULT_TIMEOUT)


if __name__ == "__main__":
    unittest.main()
