"""SSO con Microsoft Entra ID (OIDC, Authorization Code + PKCE), sin dependencias externas.

- Cliente confidencial: el secreto vive en un Secret montado (/run/omega-oidc/client-secret).
- El ID token se valida: RS256 con las claves públicas del tenant (JWKS), emisor, audiencia,
  vencimiento, nonce y tenant. La verificación RSA compara la codificación PKCS#1 v1.5 completa.
- El rol sale de los app roles de Entra (claim «roles»): el mayor que corresponda. Sin rol → sin acceso.
- La cuenta local «admin» queda como acceso de emergencia (break-glass), auditado.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import urllib.parse
import urllib.request

from . import auth, config as settings, data
from .errores import EntradaInvalida

SECRET_FILE = settings.OIDC_SECRET_FILE
LOGIN = "https://login.microsoftonline.com"
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
DEFAULT_ROLES = {"OMEGA.Lector": "lector", "OMEGA.Analista": "analista",
                 "OMEGA.Revisor": "revisor", "OMEGA.Admin": "admin"}
SKEW = 120
MIN_RSA_BITS = settings.OIDC_MIN_RSA_BITS or 2048
# SHA-256 DigestInfo (RFC 8017, 9.2)
SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
_jwks_cache: dict = {}


class OidcError(ValueError):
    """Fallo de autenticación comunicable sin detalles sensibles."""


def initialize() -> None:
    with data.connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS oidc_config(id INTEGER PRIMARY KEY CHECK(id=1), tenant TEXT NOT NULL,
          client_id TEXT NOT NULL, redirect_base TEXT NOT NULL, roles TEXT NOT NULL, enabled INTEGER NOT NULL,
          updated TEXT NOT NULL, updated_by TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS oidc_pending(state TEXT PRIMARY KEY, nonce TEXT NOT NULL, verifier TEXT NOT NULL,
          created REAL NOT NULL);
        """)
        # Las columnas de origen de users las agrega la migración 2 (omega/migraciones.py).


def config() -> dict:
    with data.connect() as con:
        row = con.execute("SELECT * FROM oidc_config WHERE id=1").fetchone()
    cfg = dict(row) if row else {"tenant": "", "client_id": "", "redirect_base": "http://localhost:8085",
                                  "roles": json.dumps(DEFAULT_ROLES), "enabled": 0}
    cfg.pop("id", None)
    cfg["roles"] = json.loads(cfg["roles"])
    cfg["secret_configurado"] = SECRET_FILE.is_file() and bool(SECRET_FILE.read_text().strip())
    cfg["listo"] = bool(cfg["enabled"] and cfg["tenant"] and cfg["client_id"] and cfg["secret_configurado"])
    if settings.PUBLIC_HOST:
        cfg["redirect_base"] = "https://" + settings.PUBLIC_HOST
    cfg["redirect_uri"] = cfg["redirect_base"].rstrip("/") + settings.PREFIJO + "/api/oidc/callback"
    return cfg


def public_status() -> dict:
    cfg = config()
    return {"enabled": cfg["listo"], "proveedor": "Microsoft Entra ID"}


def save_config(actor: str, obj: dict) -> dict:
    tenant = str(obj.get("tenant", "")).strip().lower()
    client = str(obj.get("client_id", "")).strip().lower()
    base = str(obj.get("redirect_base", "")).strip().rstrip("/")
    if tenant and not UUID.fullmatch(tenant):
        raise EntradaInvalida("El tenant debe ser el ID (GUID) del directorio de Entra")
    if client and not UUID.fullmatch(client):
        raise EntradaInvalida("El client ID debe ser el GUID de la aplicación registrada")
    if settings.PUBLIC_HOST and base != "https://" + settings.PUBLIC_HOST:
        raise EntradaInvalida("La URL base debe coincidir con el dominio HTTPS configurado en el Core")
    parts = urllib.parse.urlsplit(base)
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username is not None or parts.password is not None or parts.path or parts.query or parts.fragment:
        raise EntradaInvalida("La URL base debe ser esquema://host[:puerto], sin ruta")
    if parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1"):
        raise EntradaInvalida("Solo se admite http para localhost; en otro host, https")
    roles = obj.get("roles") or DEFAULT_ROLES
    if not isinstance(roles, dict) or not all(isinstance(k, str) and v in auth.ROLES for k, v in roles.items()):
        raise EntradaInvalida("Mapeo de roles inválido")
    enabled = obj.get("enabled") is True
    with data.connect() as con:
        con.execute("INSERT INTO oidc_config VALUES(1,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET tenant=excluded.tenant,"
                    "client_id=excluded.client_id,redirect_base=excluded.redirect_base,roles=excluded.roles,"
                    "enabled=excluded.enabled,updated=excluded.updated,updated_by=excluded.updated_by",
                    (tenant, client, base, json.dumps(roles), int(enabled), data.now(), actor))
    auth.audit(actor, "ajustes.sso", tenant or "-", f"habilitado={enabled} cliente={client}")
    return config()


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def authorize_url() -> str:
    cfg = config()
    if not cfg["listo"]:
        raise OidcError("SSO no configurado")
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    with data.connect() as con:
        con.execute("DELETE FROM oidc_pending WHERE created<?", (time.time() - 600,))
        con.execute("INSERT INTO oidc_pending VALUES(?,?,?,?)", (state, nonce, verifier, time.time()))
    challenge = _b64url(hashlib.sha256(verifier.encode()).digest())
    query = urllib.parse.urlencode({"client_id": cfg["client_id"], "response_type": "code",
                                    "redirect_uri": cfg["redirect_uri"], "response_mode": "query",
                                    "scope": "openid profile email", "state": state, "nonce": nonce,
                                    "code_challenge": challenge, "code_challenge_method": "S256"})
    return f"{LOGIN}/{cfg['tenant']}/oauth2/v2.0/authorize?{query}"


def _http(url: str, body: bytes | None = None) -> dict:
    req = urllib.request.Request(url, data=body, headers={"Accept": "application/json",
                                 **({"Content-Type": "application/x-www-form-urlencoded"} if body else {})})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read(2 * 1024 * 1024))


def _rsa_verify(n: int, e: int, signed: bytes, signature: bytes) -> bool:
    k = (n.bit_length() + 7) // 8
    if n.bit_length() < MIN_RSA_BITS or len(signature) != k:
        return False
    em = pow(int.from_bytes(signature, "big"), e, n).to_bytes(k, "big")
    digest_info = SHA256_PREFIX + hashlib.sha256(signed).digest()
    expected = b"\x00\x01" + b"\xff" * (k - len(digest_info) - 3) + b"\x00" + digest_info
    return hmac.compare_digest(em, expected)


def validate_id_token(token: str, cfg: dict, nonce: str, fetch=_http) -> dict:
    try:
        head_b64, body_b64, sig_b64 = token.split(".")
        header, claims = json.loads(_unb64(head_b64)), json.loads(_unb64(body_b64))
        signature = _unb64(sig_b64)
    except (ValueError, json.JSONDecodeError):
        raise OidcError("Token con formato inválido")
    if header.get("alg") != "RS256":
        raise OidcError("Algoritmo de firma no admitido")
    url = f"{LOGIN}/{cfg['tenant']}/discovery/v2.0/keys"
    cached = _jwks_cache.get(url)
    keys = cached["keys"] if cached and time.time() - cached["at"] < 3600 else None
    if keys is None or not any(k.get("kid") == header.get("kid") for k in keys):
        keys = fetch(url).get("keys", [])  # rotación de claves: se vuelve a pedir si el kid no está
        _jwks_cache[url] = {"keys": keys, "at": time.time()}
    key = next((k for k in keys if k.get("kid") == header.get("kid") and k.get("kty") == "RSA"), None)
    if key is None:
        raise OidcError("Clave de firma desconocida")
    n, e = int.from_bytes(_unb64(key["n"]), "big"), int.from_bytes(_unb64(key["e"]), "big")
    if not _rsa_verify(n, e, f"{head_b64}.{body_b64}".encode(), signature):
        raise OidcError("Firma del token inválida")
    now = time.time()
    if claims.get("iss") != f"{LOGIN}/{cfg['tenant']}/v2.0":
        raise OidcError("Emisor inválido")
    if claims.get("aud") != cfg["client_id"]:
        raise OidcError("Audiencia inválida")
    if claims.get("tid", "").lower() != cfg["tenant"]:
        raise OidcError("Tenant inválido")
    if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < now - SKEW:
        raise OidcError("Token vencido")
    if isinstance(claims.get("nbf"), (int, float)) and claims["nbf"] > now + SKEW:
        raise OidcError("Token todavía no válido")
    if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
        raise OidcError("Nonce inválido")
    return claims


def complete(state: str, code: str, fetch=_http) -> tuple[str, dict]:
    cfg = config()
    if not cfg["listo"]:
        raise OidcError("SSO no configurado")
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute("SELECT * FROM oidc_pending WHERE state=?", (state,)).fetchone()
        con.execute("DELETE FROM oidc_pending WHERE state=?", (state,))  # un solo uso
    if row is None or time.time() - row["created"] > 600:
        raise OidcError("Solicitud de ingreso vencida o desconocida")
    body = urllib.parse.urlencode({"client_id": cfg["client_id"], "grant_type": "authorization_code", "code": code,
                                   "redirect_uri": cfg["redirect_uri"], "code_verifier": row["verifier"],
                                   "client_secret": SECRET_FILE.read_text().strip(),
                                   "scope": "openid profile email"}).encode()
    answer = fetch(f"{LOGIN}/{cfg['tenant']}/oauth2/v2.0/token", body)
    if "id_token" not in answer:
        raise OidcError("Entra no devolvió un ID token")
    claims = validate_id_token(answer["id_token"], cfg, row["nonce"], fetch)
    granted = [cfg["roles"][r] for r in claims.get("roles") or [] if r in cfg["roles"]]
    if not granted:
        auth.audit(str(claims.get("preferred_username", "-"))[:64], "sesion.sso.sin_rol", "entra")
        raise OidcError("Tu usuario no tiene un rol de OMEGA asignado en Entra ID")
    role = max(granted, key=auth.ROLES.index)
    return provision(claims, role)


def provision(claims: dict, role: str) -> tuple[str, dict]:
    oid = str(claims.get("oid") or "")
    upn = str(claims.get("preferred_username") or claims.get("email") or oid).lower()[:120]
    display = " ".join(str(claims.get("name") or upn).split())[:80]
    if not UUID.fullmatch(oid):
        raise OidcError("Identidad sin oid válido")
    with data.connect() as con:
        row = con.execute("SELECT username,active FROM users WHERE external_id=?", (oid,)).fetchone()
        if row and not row["active"]:
            raise OidcError("Usuario desactivado en OMEGA")
        username = row["username"] if row else upn
        if row is None:
            if con.execute("SELECT 1 FROM users WHERE username=?", (upn,)).fetchone():
                raise OidcError("Conflicto con una cuenta local del mismo nombre")
            con.execute("INSERT INTO users(username,display,role,salt,pw_hash,iterations,active,failures,locked_until,"
                        "created,updated,source,external_id) VALUES(?,?,?,'','!sso',0,1,0,NULL,?,?,'entra',?)",
                        (username, display, role, data.now(), data.now(), oid))
        else:
            con.execute("UPDATE users SET role=?,display=?,updated=? WHERE username=?",
                        (role, display, data.now(), username))
    token = auth.open_session(username)
    auth.audit(username, "sesion.sso.inicio", "entra", "rol=" + role)
    return token, auth.user_session(username)
