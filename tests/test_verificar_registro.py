"""ops/omega/verificar_registro.py: clasificación de imágenes por digest, política de visibilidad y salida."""
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from omega import config

RAIZ = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("verificar_registro", RAIZ / "ops/omega/verificar_registro.py")
verificar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verificar)

D1, D2, D3, D4 = ("sha256:" + c * 64 for c in "abcd")
USUARIO, TOKEN = "usuario-prueba", "clave-secreta-ZZ9"
TOKEN_BEARER = "bearer-secreto-QQ7"


class RegistroSimulado(BaseHTTPRequestHandler):
    """Espacio `ns`: pub (público), priv (Bearer con credenciales), falta (404), veda (403 aun con credenciales)."""
    protocol_version = "HTTP/1.0"

    def log_message(self, *_):
        pass

    def responder(self, codigo, cuerpo=b"", cabeceras=None):
        self.send_response(codigo)
        for k, v in (cabeceras or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def do_GET(self):
        puerto = self.server.server_address[1]
        if self.path.startswith("/token"):
            auth = self.headers.get("Authorization", "")
            import base64
            esperado = "Basic " + base64.b64encode(f"{USUARIO}:{TOKEN}".encode()).decode()
            if auth and auth != esperado:
                return self.responder(401)
            token = TOKEN_BEARER if auth else "anonimo"
            return self.responder(200, json.dumps({"token": token}).encode())
        m = re.fullmatch(r"/v2/ns/([a-z0-9-]+)/manifests/(sha256:[0-9a-f]{64}|[A-Za-z0-9_.-]{1,64})", self.path)
        if not m:
            return self.responder(404)
        paquete = m.group(1)
        auth = self.headers.get("Authorization", "")
        if not m.group(2).startswith("sha256:"):  # etiqueta: solo existe omega:1.5.6, que resuelve a D3
            if paquete != "omega" or m.group(2) != "1.5.6":
                return self.responder(404)
            cabecera = {"Docker-Content-Digest": D3}
            if getattr(self.server, "omega_publico", False) or auth == f"Bearer {TOKEN_BEARER}":
                return self.responder(200, b"{}", cabecera)
            return self.responder(401, cabeceras=self.desafio(puerto))
        if paquete == "omega-pub" or (paquete == "omega" and getattr(self.server, "omega_publico", False)):
            return self.responder(200, b"{}")
        if paquete == "omega-ajeno":
            return self.responder(401, cabeceras={
                "WWW-Authenticate": f'Bearer realm="http://localhost:{puerto}/token",service="ajeno"'})
        if paquete == "omega-falta":
            return self.responder(404 if auth else 401, cabeceras=self.desafio(puerto) if not auth else None)
        if auth != f"Bearer {TOKEN_BEARER}" and paquete != "omega-veda":
            return self.responder(401, cabeceras=self.desafio(puerto))
        if paquete == "omega-veda":
            return self.responder(403 if auth else 401, cabeceras=None if auth else self.desafio(puerto))
        return self.responder(200, b"{}")

    @staticmethod
    def desafio(puerto):
        return {"WWW-Authenticate": f'Bearer realm="http://127.0.0.1:{puerto}/token",service="simulado"'}


class ServidorBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servidor = ThreadingHTTPServer(("127.0.0.1", 0), RegistroSimulado)
        threading.Thread(target=cls.servidor.serve_forever, daemon=True).start()
        cls.registro = f"127.0.0.1:{cls.servidor.server_address[1]}/ns"

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()
        cls.servidor.server_close()

    def cliente(self):
        return verificar.Registro(self.registro, inseguro=True, timeout=2, reintentos=1, espera=0)


CREDENCIALES = (USUARIO, TOKEN)


class Clasificacion(ServidorBase):
    def estado(self, paquete, credenciales=CREDENCIALES):
        return verificar.clasificar(self.cliente(), paquete, D1, credenciales)[0]

    def test_estados_con_credenciales(self):
        self.assertEqual(self.estado("omega-pub"), "publica")
        self.assertEqual(self.estado("omega-priv"), "privada")
        self.assertEqual(self.estado("omega-falta"), "ausente")
        self.assertEqual(self.estado("omega-veda"), "sin_permiso")

    def test_estados_sin_credenciales(self):
        self.assertEqual(self.estado("omega-pub", None), "publica")
        self.assertEqual(self.estado("omega-priv", None), "no_anonima")
        self.assertEqual(self.estado("omega-veda", None), "no_anonima")

    def test_credenciales_invalidas_son_sin_permiso(self):
        self.assertEqual(self.estado("omega-priv", (USUARIO, "otra")), "sin_permiso")

    def test_registro_inalcanzable(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            puerto = s.getsockname()[1]
        cliente = verificar.Registro(f"127.0.0.1:{puerto}/ns", inseguro=True, timeout=1, reintentos=2, espera=0)
        self.assertEqual(verificar.clasificar(cliente, "omega-pub", D1, None)[0], "inalcanzable")

    def test_http_solo_para_hosts_locales(self):
        with self.assertRaises(verificar.ErrorUso):
            verificar.Registro("ghcr.io/org", inseguro=True)
        self.assertEqual(verificar.Registro("ghcr.io/org").esquema, "https")


class Politica(unittest.TestCase):
    def test_evaluar(self):
        casos = [("publica", "privada", False, "exposicion"), ("privada", "privada", True, ""),
                 ("no_anonima", "privada", True, ""), ("publica", "publica", True, ""),
                 ("privada", "publica", False, "no_publica"), ("ausente", "privada", False, "ausente"),
                 ("sin_permiso", "publica", False, "sin_permiso"), ("inalcanzable", "privada", False, "inalcanzable")]
        for estado, declarada, bien, accion in casos:
            self.assertEqual(verificar.evaluar(estado, declarada), (bien, accion), (estado, declarada))

    def test_mensajes_accionables(self):
        self.assertIn("migrar_registro.py copiar --aplicar", verificar.ACCIONES["ausente"])
        self.assertIn("Manage Actions access", verificar.ACCIONES["sin_permiso"])
        self.assertIn("privada en GitHub", verificar.ACCIONES["exposicion"])
        self.assertIn("visibilidad-imagenes.json", verificar.ACCIONES["no_publica"])


class Descubrimiento(unittest.TestCase):
    def test_arbol_minimo(self):
        ph = config.DEFAULT_REGISTRY
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            for relativo, texto in {
                "omega/engines.py": f'"{ph}/omega-v2-cdxgen@{D1}"\n',
                "omega/engine_lock.json": f'"{ph}/omega-v2-dast@{D2}"',
                "omega/extended_lock.json": f'"{ph}/omega-v2-grype@{D3}"',
                "infra/k8s/omega-system/deployment.yaml": f"image: reg.local:5000/omega/omega-backend@{D4}\n",
            }.items():
                (raiz / relativo).parent.mkdir(parents=True, exist_ok=True)
                (raiz / relativo).write_text(texto)
            encontradas = verificar.descubrir(raiz, "ghcr.io/org", base=D1)
        self.assertEqual(encontradas, {f"omega-v2-cdxgen@{D1}": D1, f"omega-v2-dast@{D2}": D2,
                                       f"omega-v2-grype@{D3}": D3, f"omega-backend@{D4}": D4, f"omega@{D1}": D1})

    def test_sin_imagenes(self):
        with tempfile.TemporaryDirectory() as tmp:
            for relativo in verificar.migrar.ARCHIVOS_REFERENCIAS:
                (Path(tmp) / relativo).parent.mkdir(parents=True, exist_ok=True)
                (Path(tmp) / relativo).write_text("nada\n")
            with self.assertRaises(verificar.ErrorUso):
                verificar.descubrir(Path(tmp), "ghcr.io/org")


class TablaDeVisibilidad(unittest.TestCase):
    def test_cubre_todos_los_paquetes_del_repositorio_con_motivo(self):
        por_defecto, tabla = verificar.cargar_visibilidad()
        self.assertEqual(por_defecto, "privada")
        paquetes = {p.split("@")[0] for p in verificar.descubrir(RAIZ, "ghcr.io/org", base=D1)}
        self.assertEqual(len(paquetes), 17, sorted(paquetes))
        self.assertFalse(paquetes - set(tabla), paquetes - set(tabla))
        self.assertFalse(set(tabla) - paquetes, set(tabla) - paquetes)
        for nombre, dato in tabla.items():
            self.assertEqual(set(dato), {"visibilidad", "publicable", "motivo"}, nombre)
            self.assertIn(dato["visibilidad"], ("privada", "publica"), nombre)
            self.assertTrue(dato["motivo"].strip(), nombre)
            self.assertFalse(dato["visibilidad"] == "publica" and not dato["publicable"], nombre)
        self.assertEqual({n for n, d in tabla.items() if d["publicable"]}, {"omega-v2-cdxgen", "omega-v2-trivy-offline"})
        self.assertEqual({n for n, d in tabla.items() if d["visibilidad"] == "publica"}, set())


class ConServidor(ServidorBase):
    def tabla(self, tmp, visibilidades=None):
        ruta = Path(tmp) / "vis.json"
        ruta.write_text(json.dumps({"por_defecto": "privada", "imagenes": {
            n: {"visibilidad": v, "publicable": True, "motivo": "prueba"} for n, v in (visibilidades or {}).items()}}))
        return ruta

    def arbol(self, tmp, paquetes):
        raiz = Path(tmp) / "repo"
        for relativo in verificar.migrar.ARCHIVOS_REFERENCIAS:
            (raiz / relativo).parent.mkdir(parents=True, exist_ok=True)
            (raiz / relativo).write_text("")
        (raiz / "omega/engines.py").write_text("\n".join(
            f'"{config.DEFAULT_REGISTRY}/{p}@{D1}"' for p in paquetes))
        return raiz

    def correr(self, tmp, paquetes, tabla, extra=(), entorno=None):
        raiz = self.arbol(tmp, paquetes)
        env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_ACTOR", "GITHUB_TOKEN", "REGISTRY_USER",
                                                                 "REGISTRY_PASSWORD", "GITHUB_STEP_SUMMARY")}
        env.update(entorno or {})
        return subprocess.run(["python3", str(RAIZ / "ops/omega/verificar_registro.py"), "--registro", self.registro,
                               "--raiz", str(raiz), "--inseguro", "--visibilidad", str(tabla), *extra],
                              capture_output=True, text=True, env=env)

    def test_todo_bien_salida_0_y_sin_filtrar_el_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = self.correr(tmp, ["omega-pub", "omega-priv"], self.tabla(tmp, {"omega-pub": "publica", "omega-priv": "privada"}),
                              entorno={"REGISTRY_USER": USUARIO, "REGISTRY_PASSWORD": TOKEN})
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        for texto in (res.stdout, res.stderr):
            self.assertNotIn(TOKEN, texto)
            self.assertNotIn(TOKEN_BEARER, texto)

    def test_imagen_privada_legible_sin_credenciales_es_exposicion(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = self.correr(tmp, ["omega-pub"], self.tabla(tmp, {"omega-pub": "privada"}), extra=["--sin-credenciales"])
        self.assertEqual(res.returncode, 1)
        self.assertIn("cambiá la visibilidad del paquete a privada en GitHub", res.stdout)

    def test_publica_esperada_pero_privada(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = self.correr(tmp, ["omega-priv"], self.tabla(tmp, {"omega-priv": "publica"}),
                              entorno={"REGISTRY_USER": USUARIO, "REGISTRY_PASSWORD": TOKEN})
        self.assertEqual(res.returncode, 1)
        self.assertIn("actualizá ops/omega/visibilidad-imagenes.json", res.stdout)

    def test_ausente_y_sin_permiso_dan_error_con_accion(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = self.correr(tmp, ["omega-falta", "omega-veda"], self.tabla(tmp), entorno={
                "GITHUB_ACTOR": USUARIO, "GITHUB_TOKEN": TOKEN})
        self.assertEqual(res.returncode, 1)
        self.assertIn("observada=ausente", res.stdout)
        self.assertIn("observada=sin_permiso", res.stdout)
        self.assertIn("migrar_registro.py copiar --aplicar", res.stdout)
        self.assertIn("Manage Actions access", res.stdout)
        self.assertNotIn(TOKEN, res.stdout + res.stderr)

    def test_json_y_resumen_de_github(self):
        with tempfile.TemporaryDirectory() as tmp:
            resumen = Path(tmp) / "resumen.md"
            res = self.correr(tmp, ["omega-pub"], self.tabla(tmp, {"omega-pub": "publica"}), extra=["--json", "--sin-credenciales"],
                              entorno={"GITHUB_STEP_SUMMARY": str(resumen)})
            self.assertEqual(res.returncode, 0, res.stderr)
            datos = json.loads(res.stdout)
            self.assertEqual(datos["imagenes"][0]["estado"], "publica")
            texto = resumen.read_text()
        self.assertIn("| omega-pub | `aaaaaaaaaaaa` | publica | publica | OK |", texto)

    def test_token_por_entrada_estandar(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = self.arbol(tmp, ["omega-priv"])
            res = subprocess.run(["python3", str(RAIZ / "ops/omega/verificar_registro.py"), "--registro",
                                  self.registro, "--raiz", str(raiz), "--inseguro", "--visibilidad",
                                  str(self.tabla(tmp, {"omega-priv": "privada"})), "--usuario", USUARIO, "--token-stdin"],
                                 input=TOKEN + "\n", capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class BaseLegada(ConServidor):
    """La base omega:1.5.6 se resuelve por etiqueta y se verifica sin pasar `--base` ni OMEGA_BASE_DIGEST."""
    CRED = {"REGISTRY_USER": USUARIO, "REGISTRY_PASSWORD": TOKEN}

    def test_base_verificada_solo_con_la_etiqueta(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = self.correr(tmp, ["omega-priv"], self.tabla(tmp), extra=["--base-etiqueta", "1.5.6"], entorno=self.CRED)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("omega@" + D3[:19], res.stdout)
        self.assertNotIn(TOKEN, res.stdout + res.stderr)

    def test_sin_la_etiqueta_la_base_no_figura(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = self.correr(tmp, ["omega-priv"], self.tabla(tmp), entorno=self.CRED)
        self.assertNotIn("omega@", res.stdout)

    def test_base_legible_sin_credenciales_es_exposicion(self):
        self.servidor.omega_publico = True
        try:
            with tempfile.TemporaryDirectory() as tmp:
                res = self.correr(tmp, ["omega-priv"], self.tabla(tmp), extra=["--base-etiqueta", "1.5.6"], entorno=self.CRED)
        finally:
            self.servidor.omega_publico = False
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("omega@" + D3[:19], res.stdout)
        self.assertIn("observada=publica", res.stdout)
        self.assertIn("cambiá la visibilidad del paquete a privada en GitHub", res.stdout)

    def test_etiqueta_inexistente_falla_con_mensaje_claro(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = self.correr(tmp, ["omega-priv"], self.tabla(tmp), extra=["--base-etiqueta", "9.9.9"], entorno=self.CRED)
        self.assertEqual(res.returncode, 2)
        self.assertIn("No se encontró", res.stderr)
        self.assertIn("omega:9.9.9", res.stderr)

    def test_base_ilegible_sin_credenciales_falla_con_mensaje_claro(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = self.correr(tmp, ["omega-priv"], self.tabla(tmp), extra=["--base-etiqueta", "1.5.6", "--sin-credenciales"])
        self.assertEqual(res.returncode, 2)
        self.assertIn("No se encontró", res.stderr)


class RealmAjeno(ServidorBase):
    def test_no_se_envian_credenciales_a_un_realm_de_otro_host(self):
        with self.assertRaises(verificar.ErrorUso) as ctx:
            self.cliente().manifiesto("omega-ajeno", D1, CREDENCIALES)
        self.assertIn("no se envían credenciales", str(ctx.exception))
        self.assertNotIn(TOKEN, str(ctx.exception))

    def test_el_error_llega_al_usuario_con_salida_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "repo"
            for relativo in verificar.migrar.ARCHIVOS_REFERENCIAS:
                (raiz / relativo).parent.mkdir(parents=True, exist_ok=True)
                (raiz / relativo).write_text("")
            (raiz / "omega/engines.py").write_text(f'"{config.DEFAULT_REGISTRY}/omega-ajeno@{D1}"')
            res = subprocess.run(["python3", str(RAIZ / "ops/omega/verificar_registro.py"), "--registro", self.registro,
                                  "--raiz", str(raiz), "--inseguro", "--usuario", USUARIO, "--token-stdin"],
                                 input=TOKEN + "\n", capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)
        self.assertIn("no se envían credenciales", res.stderr)
        self.assertNotIn(TOKEN, res.stdout + res.stderr)

    def test_anonimo_no_se_bloquea(self):
        self.assertEqual(self.cliente().manifiesto("omega-ajeno", D1), "denegado")

    def test_realm_del_mismo_host_y_de_la_plataforma_conocida(self):
        reg = verificar.Registro("ghcr.io/org")
        pedidos = []
        reg._pedir = lambda url, cab: (pedidos.append((url, cab)), (200, {}, b'{"token":"t"}'))[1]
        self.assertEqual(reg._token('Bearer realm="https://ghcr.io/token",service="ghcr.io"', "org/x", CREDENCIALES), "t")
        self.assertIn("Authorization", pedidos[0][1])
        with self.assertRaises(verificar.ErrorUso):
            reg._token('Bearer realm="https://ghcr.io.evil.example/token"', "org/x", CREDENCIALES)
        with self.assertRaises(verificar.ErrorUso):
            reg._token('Bearer realm="https://auth.docker.io/token"', "org/x", CREDENCIALES)
        self.assertEqual(len(pedidos), 1)


class Uso(unittest.TestCase):
    def ejecutar(self, *args, entorno=None):
        env = {k: v for k, v in os.environ.items() if k != "OMEGA_REGISTRY"}
        env.update(entorno or {})
        return subprocess.run(["python3", str(RAIZ / "ops/omega/verificar_registro.py"), *args],
                              capture_output=True, text=True, env=env)

    def test_ayuda(self):
        self.assertEqual(self.ejecutar("--help").returncode, 0)

    def test_sin_registro_definido_es_error_de_uso(self):
        res = self.ejecutar("--sin-credenciales")
        self.assertEqual(res.returncode, 2)
        self.assertIn("ERROR:", res.stderr)

    def test_registro_con_esquema_es_error_de_uso(self):
        self.assertEqual(self.ejecutar("--registro", "https://ghcr.io/org").returncode, 2)

    def test_credenciales_incompletas(self):
        res = self.ejecutar("--registro", "ghcr.io/org", entorno={"REGISTRY_USER": "x"})
        self.assertEqual(res.returncode, 2)
        self.assertIn("Credenciales incompletas", res.stderr)

    def test_sin_red_es_inalcanzable_con_salida_1(self):
        res = self.ejecutar("--registro", "registro-inexistente.invalid/omega", "--sin-credenciales")
        self.assertEqual(res.returncode, 1)
        self.assertIn("observada=inalcanzable", res.stdout)
        self.assertIn("revisá el nombre del registro", res.stdout)


def _puerto_libre():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(shutil.which("registry") and shutil.which("crane"),
                     "requiere los binarios registry (distribution) y crane")
class ConRegistroReal(unittest.TestCase):
    def test_imagen_existente_y_ausente_contra_distribution(self):
        with tempfile.TemporaryDirectory() as tmp:
            puerto = _puerto_libre()
            cfg = Path(tmp) / "r.yml"
            cfg.write_text(f"version: 0.1\nstorage:\n  filesystem:\n    rootdirectory: {tmp}/datos\n"
                           f"http:\n  addr: 127.0.0.1:{puerto}\nlog:\n  level: error\n")
            proceso = subprocess.Popen(["registry", "serve", str(cfg)], stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL)
            try:
                for _ in range(50):
                    with socket.socket() as s:
                        if s.connect_ex(("127.0.0.1", puerto)) == 0:
                            break
                    time.sleep(0.1)
                capa = Path(tmp) / "capa.tar"
                import tarfile
                with tarfile.open(capa, "w") as tar:
                    info = tarfile.TarInfo("dato.txt")
                    info.size = 2
                    tar.addfile(info, io.BytesIO(b"ok"))
                ref = f"127.0.0.1:{puerto}/ns/omega-backend"
                subprocess.run(["crane", "append", "--insecure", "-t", ref + ":t", "-f", str(capa)], check=True,
                               capture_output=True)
                digest = subprocess.run(["crane", "digest", "--insecure", ref + ":t"], check=True,
                                        capture_output=True, text=True).stdout.strip()
                cliente = verificar.Registro(f"127.0.0.1:{puerto}/ns", inseguro=True, timeout=3, reintentos=1)
                self.assertEqual(verificar.clasificar(cliente, "omega-backend", digest, None)[0], "publica")
                self.assertEqual(verificar.clasificar(cliente, "omega-backend", D4, None)[0], "ausente")
            finally:
                proceso.terminate()
                proceso.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
