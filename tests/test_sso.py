"""SSO con Entra ID: validación criptográfica real del ID token contra un Entra simulado (#9, #4)."""
import base64
import hashlib
import json
import secrets
import tempfile
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

from omega import auth, config, data, oidc

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
OID = "99999999-8888-7777-6666-555555555555"


def _probable_prime(bits):
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if any(n % p == 0 for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)):
            continue
        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2; r += 1
        for _ in range(24):
            x = pow(secrets.randbelow(n - 3) + 2, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                break
        else:
            return n


def rsa_key(bits=2048):
    e = 65537
    while True:
        p, q = _probable_prime(bits // 2), _probable_prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e and (p * q).bit_length() == bits:
            return p * q, e, pow(e, -1, phi)


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class FakeEntra:
    def __init__(self, key, kid="k1"):
        self.n, self.e, self.d = key
        self.kid = kid
        self.claims = {}
        self.header = {"alg": "RS256", "kid": kid, "typ": "JWT"}
        self.tamper = False
        self.calls = []

    def sign(self, header, claims):
        head, body = b64(json.dumps(header).encode()), b64(json.dumps(claims).encode())
        k = (self.n.bit_length() + 7) // 8
        digest = oidc.SHA256_PREFIX + hashlib.sha256(f"{head}.{body}".encode()).digest()
        em = b"\x00\x01" + b"\xff" * (k - len(digest) - 3) + b"\x00" + digest
        sig = pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(k, "big")
        if self.tamper:
            body = b64(json.dumps(dict(claims, roles=["OMEGA.Admin"])).encode())
        return f"{head}.{body}.{b64(sig)}"

    def __call__(self, url, body=None):
        self.calls.append(url)
        if url.endswith("/discovery/v2.0/keys"):
            return {"keys": [{"kty": "RSA", "kid": self.kid, "n": b64(self.n.to_bytes((self.n.bit_length() + 7) // 8, "big")),
                              "e": b64(self.e.to_bytes(3, "big"))}]}
        form = urllib.parse.parse_qs(body.decode())
        assert form["client_secret"] == ["secreto-cliente"] and form["code_verifier"][0]
        return {"id_token": self.sign(self.header, self.claims)}


class SsoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa_key()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.saved = (data.ROOT, oidc.SECRET_FILE, auth.BOOTSTRAP_FILE, auth.ITERATIONS)
        data.ROOT = root / "datos"
        oidc.SECRET_FILE = root / "client-secret"
        oidc.SECRET_FILE.write_text("secreto-cliente")
        auth.BOOTSTRAP_FILE = root / "admin"
        auth.BOOTSTRAP_FILE.write_text("clave-admin-emergencia")
        auth.ITERATIONS = 1000
        oidc._jwks_cache.clear()
        data.initialize(); auth.initialize(); oidc.initialize()
        auth.create_user("t", "ana.lista", "Ana", "analista", "clave-analista-local")
        oidc.save_config("admin", {"tenant": TENANT, "client_id": CLIENT, "redirect_base": "http://localhost:8082",
                                   "enabled": True})
        self.entra = FakeEntra(self.key)

    def tearDown(self):
        data.ROOT, oidc.SECRET_FILE, auth.BOOTSTRAP_FILE, auth.ITERATIONS = self.saved
        self.temp.cleanup()

    def start(self, **claims):
        url = urllib.parse.urlsplit(oidc.authorize_url())
        q = urllib.parse.parse_qs(url.query)
        self.assertEqual(q["code_challenge_method"], ["S256"])
        self.assertEqual(q["redirect_uri"], ["http://localhost:8082/api/oidc/callback"])
        now = int(time.time())
        self.entra.claims = {"iss": f"https://login.microsoftonline.com/{TENANT}/v2.0", "aud": CLIENT, "tid": TENANT,
                             "oid": OID, "preferred_username": "Gabriela@Ejemplo.com", "name": "Gabriela",
                             "nonce": q["nonce"][0], "iat": now, "nbf": now, "exp": now + 3600,
                             "roles": ["OMEGA.Lector", "OMEGA.Revisor"], **claims}
        return q["state"][0]

    def test_ingreso_valido_con_rol_de_entra(self):
        token, user = oidc.complete(self.start(), "codigo", fetch=self.entra)
        self.assertEqual((user["username"], user["role"], user["source"]), ("gabriela@ejemplo.com", "revisor", "entra"))
        self.assertEqual(auth.resolve(token)["username"], "gabriela@ejemplo.com")
        # Segundo ingreso: mismo usuario (por oid), rol actualizado desde Entra.
        _, again = oidc.complete(self.start(roles=["OMEGA.Lector"]), "codigo", fetch=self.entra)
        self.assertEqual((again["username"], again["role"]), ("gabriela@ejemplo.com", "lector"))

    def test_rechazos(self):
        cases = {"firma alterada": dict(), "audiencia": dict(aud="otra-app"),
                 "emisor": dict(iss="https://login.microsoftonline.com/otro/v2.0"),
                 "vencido": dict(exp=int(time.time()) - 3600), "nonce": dict(nonce="otro"),
                 "tenant": dict(tid="00000000-0000-0000-0000-000000000000"), "sin rol": dict(roles=["Otro.Rol"])}
        for name, claims in cases.items():
            with self.subTest(name):
                self.entra.tamper = name == "firma alterada"
                state = self.start(**claims)
                with self.assertRaises(oidc.OidcError):
                    oidc.complete(state, "codigo", fetch=self.entra)
        self.entra.tamper = False
        self.entra.header = {"alg": "none", "kid": "k1"}
        with self.assertRaises(oidc.OidcError):
            oidc.complete(self.start(), "codigo", fetch=self.entra)

    def test_state_de_un_solo_uso(self):
        state = self.start()
        oidc.complete(state, "codigo", fetch=self.entra)
        with self.assertRaises(oidc.OidcError):
            oidc.complete(state, "codigo", fetch=self.entra)

    def test_clave_corta_rechazada(self):
        self.assertFalse(oidc._rsa_verify(2 ** 1023 + 1, 65537, b"x", b"\x00" * 128))

    def test_break_glass_y_cuentas_sso_sin_contrasena(self):
        with self.assertRaises(auth.AuthError):
            auth.login("ana.lista", "clave-analista-local")  # con SSO activo, local solo emergencia
        token, user = auth.login("admin", "clave-admin-emergencia")
        self.assertEqual(user["role"], "admin")
        self.assertIn("sesion.breakglass", [e["action"] for e in auth.audit_events()])
        oidc.complete(self.start(), "codigo", fetch=self.entra)
        with self.assertRaises(auth.AuthError):
            auth.login("gabriela@ejemplo.com", "cualquier-clave-larga")
        with self.assertRaises(auth.AuthError):
            auth.update_user("admin", "gabriela@ejemplo.com", {"password": "nueva-clave-larga-1"})
        auth.update_user("admin", "gabriela@ejemplo.com", {"active": False})
        with self.assertRaises(oidc.OidcError):
            oidc.complete(self.start(), "codigo", fetch=self.entra)

    @patch.object(config, "PUBLIC_HOST", "omega.example.org")
    def test_retorno_corporativo(self):
        # La base del despliegue prevalece sobre el valor local de la base de datos.
        url = urllib.parse.urlsplit(oidc.authorize_url())
        q = urllib.parse.parse_qs(url.query)
        self.assertEqual(q["redirect_uri"], ["https://omega.example.org/api/oidc/callback"])
        with self.assertRaises(ValueError):
            oidc.save_config("admin", {"redirect_base": "https://otro.example.org"})

    def test_configuracion_validada(self):
        with self.assertRaises(ValueError):
            oidc.save_config("admin", {"tenant": "no-guid", "client_id": CLIENT, "redirect_base": "http://localhost:1"})
        with self.assertRaises(ValueError):
            oidc.save_config("admin", {"tenant": TENANT, "client_id": CLIENT, "redirect_base": "http://omega.lan"})
        self.assertNotIn("secreto-cliente", json.dumps(oidc.config()))


if __name__ == "__main__":
    unittest.main()
