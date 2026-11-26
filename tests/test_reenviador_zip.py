import hashlib
import http.client
import importlib.util
import json
import os
import socketserver
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIB = 1024 * 1024


def cargar_reenviador():
    spec = importlib.util.spec_from_file_location("acceso_ssh", ROOT / "ops/v2/acceso-ssh.py")
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


class Upstream(BaseHTTPRequestHandler):
    """Hace de Core: devuelve cuántos bytes recibió y su SHA-256."""

    def log_message(self, *_):
        pass

    def do_POST(self):
        cuerpo = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        salida = json.dumps({"bytes": len(cuerpo), "sha": hashlib.sha256(cuerpo).hexdigest()}).encode()
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(salida)))
        self.end_headers()
        self.wfile.write(salida)


class ReenviadorZip(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.acceso = cargar_reenviador()
        cls.core = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=cls.core.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.core.server_close)
        cls.addClassCleanup(cls.core.shutdown)
        cls.core_port = cls.core.server_address[1]

    def puerta(self, app):
        servidor = socketserver.ThreadingTCPServer(("127.0.0.1", 0), self.acceso.Handler)
        servidor.daemon_threads = True
        servidor.app = app
        threading.Thread(target=servidor.serve_forever, daemon=True).start()
        self.addCleanup(servidor.server_close)
        self.addCleanup(servidor.shutdown)
        puerto = servidor.server_address[1]
        self.acceso.TARGETS[app] = (puerto, self.core_port)
        return puerto

    def pedir(self, puerto, ruta, cuerpo=b"", tamano=None, tipo="application/zip"):
        conexion = http.client.HTTPConnection("127.0.0.1", puerto, timeout=120)
        cabeceras = {"Host": f"127.0.0.1:{puerto}", "Content-Type": tipo,
                     "Content-Length": str(len(cuerpo) if tamano is None else tamano)}
        conexion.request("POST", ruta, body=cuerpo or None, headers=cabeceras)
        respuesta = conexion.getresponse()
        datos = respuesta.read()
        conexion.close()
        return respuesta.status, datos

    def test_limites_por_aplicacion(self):
        self.assertEqual(self.acceso.LIMITS["omega3"], 600 * MIB)
        self.assertEqual(self.acceso.LIMITS["argus"], 20 * MIB)
        self.assertEqual(self.acceso.LIMITS["omega2"], 20 * MIB)

    def test_omega3_recibe_zip_de_25_mib_integro(self):
        puerto = self.puerta("omega3")
        cuerpo = os.urandom(25 * MIB)
        estado, datos = self.pedir(puerto, "/api/v3/inspect", cuerpo)
        self.assertEqual(estado, 201)
        respuesta = json.loads(datos)
        self.assertEqual(respuesta["bytes"], len(cuerpo))
        self.assertEqual(respuesta["sha"], hashlib.sha256(cuerpo).hexdigest())

    def test_omega3_reenvia_por_trozos_sobre_el_umbral(self):
        puerto = self.puerta("omega3")
        cuerpo = os.urandom(2 * MIB + 17)
        estado, datos = self.pedir(puerto, "/api/upload", cuerpo)
        self.assertEqual(estado, 201)
        self.assertEqual(json.loads(datos)["sha"], hashlib.sha256(cuerpo).hexdigest())

    def test_omega3_rechaza_mas_de_600_mib_sin_leer_el_cuerpo(self):
        puerto = self.puerta("omega3")
        estado, _ = self.pedir(puerto, "/api/v3/inspect", tamano=600 * MIB + 1)
        self.assertEqual(estado, 413)

    def test_argus_conserva_su_tope_de_20_mib(self):
        puerto = self.puerta("argus")
        estado, _ = self.pedir(puerto, "/api/v1/cases", tamano=21 * MIB, tipo="application/json")
        self.assertEqual(estado, 413)

    def test_argus_sigue_reenviando_cuerpos_chicos(self):
        puerto = self.puerta("argus")
        cuerpo = os.urandom(MIB)
        estado, datos = self.pedir(puerto, "/api/v1/cases", cuerpo, tipo="application/json")
        self.assertEqual(estado, 201)
        self.assertEqual(json.loads(datos)["bytes"], len(cuerpo))


if __name__ == "__main__":
    unittest.main()
