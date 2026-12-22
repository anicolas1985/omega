"""GitLab con CA propia (OMEGA_CA_BUNDLE) y mensajes por causa en la verificación previa y la descarga.

Levanta un GitLab de prueba con HTTPS (git smart HTTP más la API v4) en localhost, con una CA generada en la prueba
(openssl del sistema o, si no está, la librería cryptography). Sin ninguna de las dos, las pruebas con servidor se omiten."""
import base64
import datetime
import http.server
import ipaddress
import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock
from urllib.parse import unquote, urlsplit

from omega import boveda, config
from omega.errores import EntradaInvalida
from omega.web import git_source

TOKEN = "glpat-prueba-OK123456"
MALO = "glpat-prueba-MALO12345"
PROYECTO = "grupo/sub/app"
GIT_ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}


def _git(*args, cwd=None):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, env=GIT_ENV,
                          check=True, capture_output=True, text=True).stdout.strip()


def generar_pki(carpeta):
    """Escribe ca.pem, srv.pem y srv.key (servidor para localhost y 127.0.0.1). None si no hay con qué generarlos."""
    if shutil.which("openssl"):
        def ssl_(*a):
            subprocess.run(["openssl", *a], cwd=carpeta, check=True, capture_output=True)
        # Python 3.13 verifica en modo estricto (VERIFY_X509_STRICT): la CA necesita keyUsage y el servidor el AKI.
        (carpeta / "ext.cnf").write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nauthorityKeyIdentifier=keyid\n")
        ssl_("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
             "-subj", "/CN=CA de prueba", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        ssl_("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=localhost")
        ssl_("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem",
             "-days", "2", "-extfile", "ext.cnf")
        return carpeta
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except ImportError:
        return None
    ahora = datetime.datetime.now(datetime.timezone.utc)

    def nombre(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def clave():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def emitir(sujeto, k, emisor, k_emisor, ca):
        b = (x509.CertificateBuilder().subject_name(nombre(sujeto)).issuer_name(nombre(emisor)).public_key(k.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(ahora - datetime.timedelta(hours=1))
             .not_valid_after(ahora + datetime.timedelta(days=2))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if ca:
            b = b.add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                              data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                              crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        else:
            b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(k_emisor.public_key()), critical=False)
        if not ca:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                            x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        return b.sign(k_emisor, hashes.SHA256())

    k_ca, k_srv = clave(), clave()
    ca = emitir("CA de prueba", k_ca, "CA de prueba", k_ca, True)
    srv = emitir("localhost", k_srv, "CA de prueba", k_ca, False)
    pem = serialization.Encoding.PEM
    (carpeta / "ca.pem").write_bytes(ca.public_bytes(pem))
    (carpeta / "srv.pem").write_bytes(srv.public_bytes(pem))
    (carpeta / "srv.key").write_bytes(k_srv.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                          serialization.NoEncryption()))
    return carpeta


class GitLabDePrueba(http.server.ThreadingHTTPServer):
    """GitLab mínimo: grupo/sub/app existe, grupo/sub/limite responde 429 y el resto 404. Token en PRIVATE-TOKEN o Basic."""

    def __init__(self, repo, pki):
        super().__init__(("127.0.0.1", 0), self.manejador())
        self.repo = repo
        contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        contexto.load_cert_chain(pki / "srv.pem", pki / "srv.key")
        self.socket = contexto.wrap_socket(self.socket, server_side=True)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, request, client_address):
        pass  # Los rechazos de certificado y los cortes de conexión son parte de lo que se prueba.

    @staticmethod
    def manejador():
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def responder(self, codigo, cuerpo=b"", tipo="application/json"):
                self.send_response(codigo)
                self.send_header("Content-Type", tipo)
                self.send_header("Content-Length", str(len(cuerpo)))
                self.end_headers()
                self.wfile.write(cuerpo)

            def autorizado(self):
                basica = self.headers.get("Authorization", "")
                if basica.startswith("Basic "):
                    basica = base64.b64decode(basica[6:]).decode().partition(":")[2]
                return TOKEN in (self.headers.get("PRIVATE-TOKEN"), basica)

            def proyecto(self, id_):
                """Código de error del proyecto, o 0 si existe y el token sirve."""
                if id_ == "grupo/sub/limite":
                    return 429
                if id_ != PROYECTO:
                    return 404 if self.autorizado() else 401
                return 0 if self.autorizado() else 401

            def do_GET(self):
                url = urlsplit(self.path)
                api = re.fullmatch(r"/api/v4/projects/([^/]+)/repository/(?:commits/([^/]+)|archive\.zip)", url.path)
                if api:
                    codigo = self.proyecto(unquote(api[1]))
                    if codigo:
                        return self.responder(codigo, b'{"message":"error"}')
                    if api[2] and api[2] not in ("HEAD", "main"):
                        return self.responder(422, b'{"message":"rama"}')
                    if api[2]:
                        sha = _git("-C", str(self.server.repo), "rev-parse", "HEAD")
                        return self.responder(200, json.dumps({"id": sha}).encode())
                    zip_ = subprocess.run(["git", "-C", str(self.server.repo), "archive", "--format=zip", "HEAD"],
                                          env=GIT_ENV, check=True, capture_output=True).stdout
                    return self.responder(200, zip_, "application/zip")
                if url.path.endswith("/info/refs") and "service=git-upload-pack" in url.query:
                    codigo = self.proyecto(url.path.removesuffix("/info/refs").strip("/").removesuffix(".git"))
                    if codigo:
                        return self.responder(codigo)
                    anuncio = subprocess.run(["git", "upload-pack", "--stateless-rpc", "--advertise-refs",
                                              str(self.server.repo)], env=GIT_ENV, check=True, capture_output=True).stdout
                    return self.responder(200, b"001e# service=git-upload-pack\n0000" + anuncio,
                                          "application/x-git-upload-pack-advertisement")
                self.responder(404)

            def do_POST(self):
                cuerpo = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                if self.headers.get("Content-Encoding") == "gzip":
                    import gzip
                    cuerpo = gzip.decompress(cuerpo)
                salida = subprocess.run(["git", "upload-pack", "--stateless-rpc", str(self.server.repo)], env=GIT_ENV,
                                        input=cuerpo, capture_output=True).stdout
                self.responder(200, salida, "application/x-git-upload-pack-result")
        return H


class ConGitLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        pki = base / "pki"
        pki.mkdir()
        if generar_pki(pki) is None:
            cls.tmp.cleanup()
            raise unittest.SkipTest("Sin openssl ni cryptography para generar la CA de prueba")
        trabajo = base / "trabajo"
        trabajo.mkdir()
        _git("init", "-q", "-b", "main", cwd=trabajo)
        (trabajo / "app.py").write_text("print('hola')\n")
        _git("add", ".", cwd=trabajo)
        _git("commit", "-q", "-m", "inicial", cwd=trabajo)
        cls.repo = base / "app.git"
        _git("clone", "-q", "--bare", str(trabajo), str(cls.repo))
        cls.ca = str(pki / "ca.pem")
        cls.servidor = GitLabDePrueba(cls.repo, pki)
        cls.host = "localhost:%d" % cls.servidor.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()
        cls.servidor.server_close()
        cls.tmp.cleanup()

    def setUp(self):
        self.enterContext(mock.patch.dict(git_source.PROVIDERS, {"gitlab": self.host}))
        self.enterContext(mock.patch.object(config, "DESTINOS_INTERNOS", ("localhost",)))
        self.enterContext(mock.patch.object(git_source, "allowed_providers", return_value=["gitlab"]))
        # La prueba corre en un puerto efímero: repositorio() y normalize_project() rechazan los puertos a propósito.
        self.enterContext(mock.patch.object(git_source, "repositorio", side_effect=lambda url: (
            "gitlab", urlsplit(url).path.strip("/").removesuffix(".git"))))
        self.enterContext(mock.patch.object(git_source, "normalize_project", side_effect=lambda p, project: project))
        self.marcar = self.enterContext(mock.patch.object(boveda, "marcar"))

    def url(self, proyecto=PROYECTO):
        return "https://" + self.host + "/" + proyecto

    def con_ca(self):
        return mock.patch.object(config, "CA_BUNDLE", self.ca)

    def inspeccionar(self, proyecto=PROYECTO, token=TOKEN, **extra):
        with mock.patch.object(git_source, "credencial_git", return_value=("gl", token)):
            return git_source.inspect_git({"provider": "gitlab", "project": proyecto, "secret_alias": "gl", **extra})


class CAPropia(ConGitLab):
    def test_sin_la_ca_el_certificado_no_es_de_confianza_y_el_mensaje_lo_dice(self):
        self.assertEqual(git_source.sondear(self.url(), TOKEN), ("FAIL", "certificado"))
        meta = {"last_test": "OK"}
        with mock.patch.object(boveda, "valor", return_value=(TOKEN, meta)), \
                self.assertRaisesRegex(EntradaInvalida, "OMEGA_CA_BUNDLE") as cm:
            git_source.credencial_git("gitlab", PROYECTO, "gl")
        self.assertNotIn(TOKEN, str(cm.exception))

    def test_sin_la_ca_la_api_tambien_dice_certificado(self):
        with self.assertRaisesRegex(EntradaInvalida, "OMEGA_CA_BUNDLE"):
            self.inspeccionar()

    def test_con_la_ca_ls_remote_funciona(self):
        with self.con_ca():
            self.assertEqual(git_source.sondear(self.url(), TOKEN), ("OK", None))
            self.assertEqual(git_source.ls_remote(self.url(), TOKEN), "OK")

    def test_con_la_ca_la_api_confia(self):
        with self.con_ca(), git_source.build_opener().open(
                git_source.Request("https://" + self.host + "/api/v4/projects/grupo%2Fsub%2Fapp/repository/commits/HEAD",
                                   headers={"PRIVATE-TOKEN": TOKEN}), timeout=20) as r:
            self.assertEqual(len(json.load(r)["id"]), 40)

    def clonar(self, historia):
        destino = Path(tempfile.mkdtemp(dir=self.tmp.name)) / "r.zip"
        with self.con_ca():
            revision = git_source._resolver("gitlab", PROYECTO, "", TOKEN)
            git_source._clonar("gitlab", PROYECTO, "", revision, TOKEN, destino, historia=historia)
        with zipfile.ZipFile(destino) as z:
            return z.namelist()

    def test_con_la_ca_clona_sin_historial(self):
        nombres = self.clonar(False)
        self.assertEqual(nombres, ["app.py"])

    def test_con_la_ca_clona_con_historial(self):
        nombres = self.clonar(True)
        self.assertIn("app.py", nombres)
        self.assertIn(".git/HEAD", nombres)

    def test_la_ca_propia_no_quita_las_del_sistema(self):
        with self.con_ca(), tempfile.TemporaryDirectory() as home:
            env = git_source._git_env("gitlab", TOKEN, home)
            ruta = next(env["GIT_CONFIG_VALUE_%d" % i] for i in range(int(env["GIT_CONFIG_COUNT"]))
                        if env["GIT_CONFIG_KEY_%d" % i] == "http.sslCAInfo")
            contenido = Path(ruta).read_text()
            self.assertIn(Path(self.ca).read_text().strip(), contenido)
            self.assertTrue(set(env) >= {"GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL"})
            self.assertNotIn("http.sslVerify", env.values())

    def test_sin_la_variable_git_no_recibe_ninguna_ca(self):
        with mock.patch.object(config, "CA_BUNDLE", ""), tempfile.TemporaryDirectory() as home:
            env = git_source._git_env("gitlab", TOKEN, home)
            claves = [env["GIT_CONFIG_KEY_%d" % i] for i in range(int(env["GIT_CONFIG_COUNT"]))]
            self.assertNotIn("http.sslCAInfo", claves)
            self.assertFalse(any(k.startswith("GIT_SSL") for k in env))

    def test_un_bundle_ilegible_da_un_mensaje(self):
        with mock.patch.object(config, "CA_BUNDLE", "/no/existe.pem"), tempfile.TemporaryDirectory() as home, \
                self.assertRaisesRegex(EntradaInvalida, "OMEGA_CA_BUNDLE"):
            git_source._git_env("gitlab", TOKEN, home)


class MensajesPorCausa(ConGitLab):
    def setUp(self):
        super().setUp()
        self.enterContext(self.con_ca())

    def precondicion(self, proyecto, token):
        meta = {"last_test": "OK"}
        with mock.patch.object(boveda, "valor", return_value=(token, meta)):
            return git_source.credencial_git("gitlab", proyecto, "gl")

    def test_token_malo_es_credencial_invalida_o_vencida_y_queda_vencido(self):
        self.assertEqual(git_source.sondear(self.url(), MALO), ("EXPIRED", "401"))
        with self.assertRaisesRegex(EntradaInvalida, "inválida o vencida") as cm:
            self.precondicion(PROYECTO, MALO)
        self.assertNotIn(MALO, str(cm.exception))
        self.marcar.assert_called_once_with("gl", "EXPIRED")

    def test_repositorio_inexistente(self):
        self.assertEqual(git_source.sondear(self.url("grupo/sub/nada"), TOKEN), ("FAIL", "404"))
        with self.assertRaisesRegex(EntradaInvalida, "no existe, o el token no tiene acceso"):
            self.precondicion("grupo/sub/nada", TOKEN)

    def test_limite_de_uso_no_deja_el_alias_vencido(self):
        resultado, causa = git_source.sondear(self.url("grupo/sub/limite"), TOKEN)
        self.assertEqual((resultado, causa), ("FAIL", "429"))
        with self.assertRaisesRegex(EntradaInvalida, "límite de uso.*Reintentá más tarde"):
            self.precondicion("grupo/sub/limite", TOKEN)
        self.marcar.assert_called_once_with("gl", "FAIL")

    def test_la_descarga_por_api_distingue_cada_causa(self):
        casos = (("grupo/sub/nada", TOKEN, "", "no existe, o el token no tiene acceso"),
                 ("grupo/sub/limite", TOKEN, "", "límite de uso"),
                 (PROYECTO, MALO, "", "inválida o vencida"),
                 (PROYECTO, TOKEN, "mala", "rama no es válida"))
        for proyecto, token, rama, esperado in casos:
            with self.subTest(esperado), self.assertRaisesRegex(EntradaInvalida, esperado) as cm:
                self.inspeccionar(proyecto, token, branch=rama)
            self.assertNotIn(token, str(cm.exception))
        self.marcar.assert_called_once_with("gl", "EXPIRED")  # solo el 401 deja el alias vencido

    def test_rama_inexistente_al_clonar(self):
        with self.assertRaisesRegex(EntradaInvalida, "rama indicada no existe|no confirmó el commit"):
            git_source._resolver("gitlab", PROYECTO, "no-existe", TOKEN)

    def test_dns(self):
        with mock.patch.dict(git_source.PROVIDERS, {"gitlab": "no-existe.invalid"}):
            self.assertEqual(git_source.sondear("https://no-existe.invalid/" + PROYECTO, TOKEN), ("FAIL", "dns"))
            with self.assertRaisesRegex(EntradaInvalida, "DNS"):
                self.inspeccionar()

    def test_conexion_rechazada(self):
        libre = socket_libre()
        with mock.patch.dict(git_source.PROVIDERS, {"gitlab": "localhost:%d" % libre}):
            self.assertEqual(git_source.sondear("https://localhost:%d/%s" % (libre, PROYECTO), TOKEN), ("FAIL", "conexion"))
            with self.assertRaisesRegex(EntradaInvalida, "No se pudo conectar"):
                self.inspeccionar()


def socket_libre():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ReconocerLaCausa(unittest.TestCase):
    def test_salida_de_git_a_causa(self):
        casos = {
            "fatal: unable to access 'https://x/': SSL certificate problem: unable to get local issuer certificate": "certificado",
            "fatal: unable to access 'https://x/': server certificate verification failed. CAfile: /etc/ssl/ca.crt": "certificado",
            "fatal: unable to access 'https://x/': Could not resolve host: x": "dns",
            "fatal: unable to access 'https://x/': Failed to connect to x port 443 after 3 ms: Connection refused": "conexion",
            "fatal: could not read Username for 'https://x': terminal prompts disabled": "401",
            "remote: Invalid username or token. Password authentication is not supported": "401",
            "fatal: unable to access 'https://x/': The requested URL returned error: 403": "403",
            "fatal: repository 'https://x/a/b.git/' not found": "404",
            "fatal: unable to access 'https://x/': The requested URL returned error: 429": "429",
            "fatal: Remote branch zzz not found in upstream origin": "rama",
            "algo que no se reconoce": None,
        }
        for salida, causa in casos.items():
            self.assertEqual(git_source._causa_git(salida), causa, salida)

    def test_cada_causa_tiene_mensaje_y_el_de_certificado_menciona_la_variable(self):
        for causa in ("certificado", "dns", "conexion", "401", "403", "404", "422", "429", "rama"):
            self.assertNotEqual(git_source._mensaje(causa), git_source.MENSAJE_GENERICO, causa)
        self.assertIn("OMEGA_CA_BUNDLE", git_source._mensaje("certificado"))
        self.assertIn("Reintentá más tarde", git_source._mensaje("429"))

    def test_403_no_marca_vencido(self):
        fallo = subprocess.CompletedProcess([], 128, "", "The requested URL returned error: 403")
        with mock.patch.object(git_source.subprocess, "run", return_value=fallo), \
                mock.patch.object(git_source, "repositorio", return_value=("github", "o/r")):
            self.assertEqual(git_source.sondear("https://github.com/o/r", "tok"), ("FAIL", "403"))


if __name__ == "__main__":
    unittest.main()
