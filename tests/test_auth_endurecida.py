"""Autenticación endurecida: límite por IP, mensaje uniforme, contraseñas comunes, PBKDF2 con rehash,
MFA TOTP (RFC 6238), cambio obligatorio del admin inicial e inactividad configurable."""
import base64
import http.cookiejar
import ipaddress
import json
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

from omega import api, auth, config, data

ADMIN_PASSWORD = "clave-inicial-de-prueba-2026"
UNIFORME = "Usuario o contraseña incorrectos"


class Client:
    def __init__(self, base, xff=None):
        self.base = base
        self.xff = xff
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))

    def call(self, method, path, body=None):
        headers = {"X-OMEGA-CSRF": "1"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if self.xff:
            headers["X-Forwarded-For"] = self.xff
        req = urllib.request.Request(self.base + path, data=payload, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=20) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    def login(self, user, password, codigo=None):
        cuerpo = {"username": user, "password": password}
        if codigo:
            cuerpo["code"] = codigo
        return self.call("POST", "/api/session", cuerpo)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        cls.original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS, config.PROXIES_CONFIABLES)
        data.ROOT = root / "datos"
        secret = root / "admin-password"
        secret.write_text(ADMIN_PASSWORD + "\n")
        auth.BOOTSTRAP_FILE = secret
        auth.ITERATIONS = 2_000
        data.initialize()
        auth.initialize()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS, config.PROXIES_CONFIABLES = cls.original
        cls.temp.cleanup()

    def setUp(self):
        auth._FALLOS_IP.clear()
        config.PROXIES_CONFIABLES = ()

    def crear(self, nombre, rol="lector", clave=None):
        clave = clave or "clave-de-" + nombre + "-segura"
        auth.ensure_user("prueba", nombre, rol, clave)
        with data.connect() as con:  # nadie de prueba debe arrancar con cambio obligatorio
            con.execute("UPDATE users SET must_change=0 WHERE username=?", (nombre,))
        return clave

    def admin_cliente(self):
        self.crear("admin.test", "admin")
        cli = Client(self.base)
        self.assertEqual(cli.login("admin.test", "clave-de-admin.test-segura")[0], 200)
        return cli


class TotpTest(unittest.TestCase):
    def test_vectores_rfc_6238_sha1(self):
        clave = b"12345678901234567890"
        for instante, esperado in ((59, "94287082"), (1111111109, "07081804"), (20000000000, "65353130")):
            self.assertEqual(auth.hotp(clave, instante // 30, 8), esperado)

    def test_ventana_y_no_reutilizacion(self):
        clave = b"12345678901234567890"
        ahora = 1_700_000_000
        contador = ahora // 30
        codigo = auth.hotp(clave, contador)
        self.assertEqual(auth.verificar_totp(clave, codigo, 0, ahora), contador)
        self.assertEqual(auth.verificar_totp(clave, auth.hotp(clave, contador - 1), 0, ahora), contador - 1)
        self.assertIsNone(auth.verificar_totp(clave, auth.hotp(clave, contador - 3), 0, ahora))
        self.assertIsNone(auth.verificar_totp(clave, codigo, contador, ahora))  # ya usado
        self.assertIsNone(auth.verificar_totp(clave, "12345", 0, ahora))
        self.assertIsNone(auth.verificar_totp(clave, "abcdef", 0, ahora))


class MensajeUniformeYLimitesTest(Base):
    def test_mensaje_igual_para_inexistente_clave_mala_bloqueo_y_sso(self):
        self.crear("uno.local")
        auth.audit("prueba", "x", "x")
        mensajes = {
            Client(self.base).login("no.existe", "incorrecta-incorrecta")[1]["error"],
            Client(self.base).login("uno.local", "incorrecta-incorrecta")[1]["error"],
        }
        for _ in range(auth.MAX_FAILURES):
            Client(self.base).login("uno.local", "incorrecta-incorrecta")
        mensajes.add(Client(self.base).login("uno.local", "clave-de-uno.local-segura")[1]["error"])
        self.assertEqual(len(mensajes), 1, mensajes)
        self.assertTrue(mensajes.pop().startswith(UNIFORME))

    def test_sso_obligatorio_no_revela_usuarios_con_clave_incorrecta(self):
        self.crear("lector.sso")
        original = auth.sso_enforced
        auth.sso_enforced = lambda: True
        try:
            existente = Client(self.base).login("lector.sso", "incorrecta-incorrecta")[1]["error"]
            inexistente = Client(self.base).login("no.existe", "incorrecta-incorrecta")[1]["error"]
        finally:
            auth.sso_enforced = original
        self.assertEqual(existente, inexistente)

    def test_limite_por_ip_aunque_cambie_el_usuario(self):
        cli = Client(self.base)
        for i in range(auth.MAX_IP_FAILURES):
            cli.login("usuario.%d" % i, "incorrecta-incorrecta")
        self.crear("legitimo")
        status, cuerpo = cli.login("legitimo", "clave-de-legitimo-segura")
        self.assertEqual(status, 401)
        self.assertTrue(cuerpo["error"].startswith(UNIFORME))

    def test_xff_se_ignora_sin_proxies_confiables(self):
        self.crear("legitimo.dos")
        for i in range(auth.MAX_IP_FAILURES):
            Client(self.base, xff="10.0.0.%d" % (i + 1)).login("x.%d" % i, "incorrecta-incorrecta")
        # Todos los intentos vinieron de 127.0.0.1: el XFF falsificado no esquivó el límite.
        self.assertEqual(Client(self.base, xff="10.9.9.9").login("legitimo.dos", "clave-de-legitimo.dos-segura")[0], 401)

    def test_xff_se_usa_con_proxy_confiable_configurado(self):
        self.crear("legitimo.tres")
        config.PROXIES_CONFIABLES = (ipaddress.ip_network("127.0.0.1/32"),)
        for i in range(auth.MAX_IP_FAILURES):
            Client(self.base, xff="198.51.100.7").login("x.%d" % i, "incorrecta-incorrecta")
        self.assertEqual(Client(self.base, xff="198.51.100.7").login(
            "legitimo.tres", "clave-de-legitimo.tres-segura")[0], 401)
        self.assertEqual(Client(self.base, xff="198.51.100.8").login(
            "legitimo.tres", "clave-de-legitimo.tres-segura")[0], 200)

    def test_ip_del_cliente_toma_la_primera_no_confiable_de_derecha_a_izquierda(self):
        proxies = (ipaddress.ip_network("10.0.0.0/8"),)
        self.assertEqual(auth.ip_del_cliente("10.0.0.1", "203.0.113.9, 10.0.0.5", proxies), "203.0.113.9")
        # Lo que el cliente antepone queda a la izquierda y no se toma en cuenta.
        self.assertEqual(auth.ip_del_cliente("10.0.0.1", "1.2.3.4, 203.0.113.9", proxies), "203.0.113.9")
        self.assertEqual(auth.ip_del_cliente("192.0.2.1", "1.2.3.4", proxies), "192.0.2.1")
        self.assertEqual(auth.ip_del_cliente("10.0.0.1", "no-es-ip", proxies), "10.0.0.1")
        self.assertEqual(auth.ip_del_cliente("", None, ()), "local")


class ContrasenasTest(Base):
    def test_rechaza_contrasenas_comunes(self):
        for clave in ("password1234", "Password1234", "123456789012", "qwertyuiop12", "aaaaaaaaaaaa",
                      "administrador"):
            with self.assertRaises(auth.AuthError, msg=clave):
                auth._check_password(clave)
        self.assertEqual(auth._check_password("vaca-azul-motor-2026"), "vaca-azul-motor-2026")

    def test_pbkdf2_vigente_es_600000(self):
        self.assertEqual(auth.ITERATIONS_POR_DEFECTO, 600_000)

    def test_rehash_al_ingresar_con_iteraciones_viejas(self):
        clave = self.crear("viejo.hash")
        salt = b"sal-vieja-0123456"
        with data.connect() as con:
            con.execute("UPDATE users SET salt=?,pw_hash=?,iterations=1000 WHERE username=?",
                        (salt.hex(), auth._hash(clave, salt, 1000), "viejo.hash"))
        self.assertEqual(Client(self.base).login("viejo.hash", clave)[0], 200)
        with data.connect() as con:
            fila = con.execute("SELECT salt,iterations,pw_hash FROM users WHERE username='viejo.hash'").fetchone()
        self.assertEqual(fila["iterations"], auth.ITERATIONS)
        self.assertNotEqual(fila["salt"], salt.hex())
        self.assertEqual(fila["pw_hash"], auth._hash(clave, bytes.fromhex(fila["salt"]), auth.ITERATIONS))
        self.assertEqual(Client(self.base).login("viejo.hash", clave)[0], 200)


class MfaTest(Base):
    def activar(self, nombre):
        clave = self.crear(nombre)
        cli = Client(self.base)
        self.assertEqual(cli.login(nombre, clave)[0], 200)
        status, alta = cli.call("POST", "/api/session/mfa/setup", {})
        self.assertEqual(status, 200, alta)
        self.assertTrue(alta["otpauth"].startswith("otpauth://totp/"))
        secreto = base64.b32decode(alta["secret"])
        codigo = auth.hotp(secreto, int(time.time()) // 30)
        status, hecho = cli.call("POST", "/api/session/mfa/enable", {"code": codigo})
        self.assertEqual(status, 200, hecho)
        return clave, secreto, hecho["recovery_codes"], cli

    def test_alta_login_con_codigo_y_recuperacion_de_un_solo_uso(self):
        clave, secreto, recuperacion, _ = self.activar("con.mfa")
        self.assertEqual(len(recuperacion), 8)
        with data.connect() as con:
            guardado = con.execute("SELECT recovery,totp_secret FROM users WHERE username='con.mfa'").fetchone()
        for codigo in recuperacion:
            self.assertNotIn(codigo, guardado["recovery"])  # solo se guardan hasheados
        status, cuerpo = Client(self.base).login("con.mfa", clave)
        self.assertEqual((status, cuerpo.get("mfa_required")), (401, True))
        self.assertEqual(Client(self.base).login("con.mfa", clave, "000000")[0], 401)
        # Código vigente: se acepta una vez; el mismo código no se reutiliza (anti repetición).
        futuro = auth.hotp(secreto, int(time.time()) // 30 + 1)
        self.assertEqual(Client(self.base).login("con.mfa", clave, futuro)[0], 200)
        self.assertEqual(Client(self.base).login("con.mfa", clave, futuro)[0], 401)
        # Recuperación: sirve una sola vez.
        self.assertEqual(Client(self.base).login("con.mfa", clave, recuperacion[0])[0], 200)
        self.assertEqual(Client(self.base).login("con.mfa", clave, recuperacion[0])[0], 401)
        acciones = {e["action"] for e in auth.audit_events()}
        self.assertTrue({"mfa.alta", "mfa.recuperacion"} <= acciones)

    def test_clave_incorrecta_con_mfa_no_revela_que_hay_mfa(self):
        _, _, _, _ = self.activar("mfa.oculto")
        status, cuerpo = Client(self.base).login("mfa.oculto", "incorrecta-incorrecta")
        self.assertEqual(status, 401)
        self.assertNotIn("mfa_required", cuerpo)

    def test_baja_exige_clave_y_codigo_y_el_admin_puede_restablecer(self):
        clave, secreto, _, cli = self.activar("baja.mfa")
        self.assertEqual(cli.call("POST", "/api/session/mfa/disable", {"password": "mala-mala-mala"})[0], 400)
        codigo = auth.hotp(secreto, int(time.time()) // 30 + 1)
        # El código del alta ya se usó; con el siguiente se da de baja.
        self.assertEqual(cli.call("POST", "/api/session/mfa/disable", {"password": clave, "code": codigo})[0], 200)
        self.assertEqual(Client(self.base).login("baja.mfa", clave)[0], 200)
        clave2, _, _, _ = self.activar("reset.mfa")
        admin = self.admin_cliente()
        self.assertEqual(admin.call("POST", "/api/users/reset.mfa", {"mfa": False})[0], 200)
        self.assertEqual(Client(self.base).login("reset.mfa", clave2)[0], 200)
        self.assertIn("mfa.baja", {e["action"] for e in auth.audit_events()})

    def test_baja_de_mfa_con_sesion_robada_se_bloquea_tras_los_fallos(self):
        clave, secreto, _, cli = self.activar("robada.mfa")
        for _ in range(auth.MAX_FAILURES):
            self.assertEqual(cli.call("POST", "/api/session/mfa/disable",
                                      {"password": clave, "code": "000000"})[0], 400)
        # Bloqueada la cuenta, ni siquiera el código correcto da de baja el segundo factor.
        codigo = auth.hotp(secreto, int(time.time()) // 30 + 1)
        self.assertEqual(cli.call("POST", "/api/session/mfa/disable", {"password": clave, "code": codigo})[0], 400)
        self.assertTrue(auth.user("robada.mfa")["mfa"])
        self.assertTrue(auth.user("robada.mfa")["locked"])

    def test_cambiar_clave_respeta_bloqueo_y_cuenta_la_ip_real(self):
        clave = self.crear("cambia.clave")
        cli = Client(self.base)
        self.assertEqual(cli.login("cambia.clave", clave)[0], 200)
        for _ in range(auth.MAX_FAILURES):
            self.assertEqual(cli.call("POST", "/api/session/password",
                                      {"current_password": "mala-mala-mala", "new_password": "otra-clave-larga-1"})[0], 400)
        self.assertIn("127.0.0.1", auth._FALLOS_IP)
        self.assertNotIn("local", auth._FALLOS_IP)
        status, _ = cli.call("POST", "/api/session/password",
                             {"current_password": clave, "new_password": "otra-clave-larga-1"})
        self.assertEqual(status, 400)  # bloqueada: la clave correcta tampoco pasa
        with data.connect() as con:
            con.execute("UPDATE users SET locked_until=NULL WHERE username='cambia.clave'")
        auth._FALLOS_IP["127.0.0.1"] = [time.time()] * auth.MAX_IP_FAILURES
        self.assertEqual(cli.call("POST", "/api/session/password",
                                  {"current_password": clave, "new_password": "otra-clave-larga-1"})[0], 400)

    def test_no_activa_con_codigo_incorrecto_ni_para_cuentas_sso(self):
        clave = self.crear("sin.mfa")
        cli = Client(self.base)
        cli.login("sin.mfa", clave)
        cli.call("POST", "/api/session/mfa/setup", {})
        self.assertEqual(cli.call("POST", "/api/session/mfa/enable", {"code": "000000"})[0], 400)
        with data.connect() as con:
            con.execute("INSERT INTO users(username,display,role,salt,pw_hash,iterations,active,failures,created,"
                        "updated,source) VALUES('sso.user','S','lector','00','00',1,1,0,?,?,'entra')",
                        (data.now(), data.now()))
        with self.assertRaises(auth.AuthError):
            auth.iniciar_mfa("sso.user")


class PrimerIngresoAdminTest(Base):
    def test_bootstrap_obliga_a_cambiar_la_contrasena(self):
        cli = Client(self.base)
        status, cuerpo = cli.login("admin", ADMIN_PASSWORD)
        self.assertEqual(status, 200)
        self.assertTrue(cuerpo["must_change_password"])
        status, cuerpo = cli.call("GET", "/api/users")
        self.assertEqual(status, 403)
        self.assertEqual(cli.call("GET", "/api/session")[1]["must_change_password"], True)
        # Con la clave actual mal, o con una común, no cambia.
        self.assertEqual(cli.call("POST", "/api/session/password",
                                  {"current_password": "mala-mala-mala", "new_password": "otra-clave-larga-2026"})[0], 400)
        self.assertEqual(cli.call("POST", "/api/session/password",
                                  {"current_password": ADMIN_PASSWORD, "new_password": "password1234"})[0], 400)
        self.assertEqual(cli.call("POST", "/api/session/password",
                                  {"current_password": ADMIN_PASSWORD, "new_password": ADMIN_PASSWORD})[0], 400)
        self.assertEqual(cli.call("POST", "/api/session/password",
                                  {"current_password": ADMIN_PASSWORD, "new_password": "nueva-clave-del-admin-26"})[0], 200)
        self.assertEqual(cli.call("GET", "/api/users")[0], 200)
        self.assertIn("usuario.cambio_clave", {e["action"] for e in auth.audit_events()})
        self.assertEqual(Client(self.base).login("admin", ADMIN_PASSWORD)[0], 401)
        nuevo = Client(self.base)
        status, cuerpo = nuevo.login("admin", "nueva-clave-del-admin-26")
        self.assertEqual(status, 200)
        self.assertFalse(cuerpo["must_change_password"])


class InactividadTest(Base):
    def test_por_defecto_entre_15_y_30_minutos_y_configurable(self):
        self.assertTrue(15 <= config.INACTIVIDAD_MINUTOS <= 30)
        self.assertEqual(auth.IDLE_MINUTES, config.INACTIVIDAD_MINUTOS)

    def test_sesion_inactiva_expira(self):
        clave = self.crear("inactivo")
        cli = Client(self.base)
        cli.login("inactivo", clave)
        self.assertEqual(cli.call("GET", "/api/session")[0], 200)
        viejo = (datetime.now(timezone.utc) - timedelta(minutes=auth.IDLE_MINUTES + 1)).isoformat()
        with data.connect() as con:
            con.execute("UPDATE sessions SET last_seen=? WHERE username='inactivo'", (viejo,))
        self.assertEqual(cli.call("GET", "/api/session")[0], 401)

    def test_config_valida_el_rango(self):
        original = config.INACTIVIDAD_MINUTOS
        try:
            config.INACTIVIDAD_MINUTOS = 2
            self.assertTrue(any("OMEGA_INACTIVIDAD_MINUTOS" in p for p in config.errores("core")))
            config.INACTIVIDAD_MINUTOS = 20
            self.assertFalse(any("OMEGA_INACTIVIDAD_MINUTOS" in p for p in config.errores("core")))
        finally:
            config.INACTIVIDAD_MINUTOS = original


class InstaladorTest(unittest.TestCase):
    def test_instalador_y_docs_avisan_borrar_o_rotar_el_archivo(self):
        raiz = Path(__file__).resolve().parent.parent
        self.assertIn("admin-password", (raiz / "docker" / "instalar.sh").read_text(encoding="utf-8"))
        self.assertIn("cambiar la contraseña", (raiz / "docker" / "instalar.sh").read_text(encoding="utf-8"))
        for doc in ("docker/README.md", "docs/IDENTIDAD_Y_APROBACIONES.md"):
            texto = (raiz / doc).read_text(encoding="utf-8")
            self.assertRegex(texto, r"(?s)admin-password.*(borr|rot)")


if __name__ == "__main__":
    unittest.main()
