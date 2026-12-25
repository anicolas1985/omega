"""Identidad local de OMEGA: usuarios, roles, sesiones y auditoría.

Sin dependencias externas. Contraseñas con PBKDF2-HMAC-SHA256; sesiones aleatorias de las que
solo se guarda el hash. Pensado para reemplazarse por OIDC sin cambiar los permisos por rol.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import struct
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import config
from . import data
from . import totp_secreto

JERARQUIA = ("lector", "analista", "revisor", "admin")
ROLES = JERARQUIA + ("auditor",)
# En la jerarquía, cada rol incluye los permisos de los anteriores.
PERMISSIONS = {
    "lector": {"leer"},
    "analista": {"evaluar", "catalogo", "arquitectura", "borrador"},
    "revisor": {"aprobar"},
    "admin": {"usuarios", "auditoria", "ajustes"},
}
# El auditor queda fuera de la jerarquía: lee todo, incluida la auditoría, y no modifica nada.
PERMISOS_ESPECIALES = {"auditor": {"leer", "auditoria"}}
# OWASP recomienda 600.000 vueltas de PBKDF2-HMAC-SHA256. Las cuentas con menos se actualizan al ingresar.
ITERATIONS_POR_DEFECTO = 600_000
ITERATIONS = ITERATIONS_POR_DEFECTO
SESSION_HOURS = 8
IDLE_MINUTES = config.INACTIVIDAD_MINUTOS or 30
MAX_FAILURES = 5
LOCK_MINUTES = 10
# Intentos fallidos por IP dentro de LOCK_MINUTES, sin importar con qué usuario se probó.
MAX_IP_FAILURES = 20
MAX_IPS_RECORDADAS = 10_000
# Mismo texto para usuario inexistente, contraseña incorrecta, cuenta bloqueada o IP limitada.
MENSAJE_LOGIN = "Usuario o contraseña incorrectos, o acceso bloqueado temporalmente por intentos fallidos"
TOTP_PASO = 30
TOTP_DIGITOS = 6
CODIGOS_RECUPERACION = 8
EMISOR_TOTP = "OMEGA"
# Contraseñas habituales de 12 o más caracteres (en minúsculas). Lista corta y local: sin consultas externas.
CONTRASENAS_COMUNES = frozenset({
    "password1234", "password12345", "password123456", "passw0rd1234", "p@ssw0rd1234", "contrasena123",
    "contrasena1234", "contraseña123", "contraseña1234", "123456789012", "1234567890123", "12345678901234",
    "111111111111", "000000000000", "123123123123", "qwertyuiop12", "qwertyuiop123", "qwertyuiopas",
    "qwerty123456", "asdfghjkl123", "abcdefghijkl", "abcdef123456", "administrador", "administrator",
    "administrator1", "admin1234567", "admin12345678", "changeme1234", "changemenow1", "letmein12345",
    "welcome12345", "welcome1234!", "iloveyou1234", "monkey123456", "dragon123456", "football1234",
    "baseball1234", "superman1234", "trustno11234", "sunshine1234", "princess1234", "master123456",
    "omega1234567", "omega12345678", "omega-admin1", "omegaomegaomega", "secretsecret", "mypassword123",
    "mypassword1234", "temporal12345", "temporal1234!", "cambiame12345", "bienvenido123", "bienvenido1234",
    "argentina1234", "boca-river123", "mi-contrasena", "micontrasena1", "micontrasena123",
}) | frozenset(line for line in (Path(__file__).with_name("contrasenas_comunes.txt").read_text(encoding="utf-8").splitlines())
               if line and not line.startswith("#"))
USERNAME = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
BOOTSTRAP_FILE = config.BOOTSTRAP_ADMIN_FILE
# Prod (host:443) y desa (host:8443) son orígenes distintos pero las cookies no distinguen puerto: cada entorno con su cookie para que una sesión no pise a la otra.
COOKIE = "omega_sesion" + ("" if config.ENTORNO == "prod" else "_" + config.ENTORNO)
# ASVS 5.0 V3.3.1 y V3.3.3: con Secure, el prefijo __Host- obliga a Path=/ sin Domain, así otro host no la pisa.
COOKIE_SEGURA = "__Host-" + COOKIE


_FALLOS_IP: dict[str, list[float]] = {}
_CERROJO_IP = threading.Lock()


class AuthError(ValueError):
    """Error de autenticación o autorización comunicable al usuario."""


class MfaRequerida(AuthError):
    """La contraseña es correcta pero falta el código del segundo factor."""


def permissions(role: str) -> set[str]:
    if role in PERMISOS_ESPECIALES:
        return set(PERMISOS_ESPECIALES[role])
    if role not in JERARQUIA:
        return set()
    result: set[str] = set()
    for item in JERARQUIA[:JERARQUIA.index(role) + 1]:
        result |= PERMISSIONS[item]
    return result


def initialize() -> None:
    with data.connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          username TEXT PRIMARY KEY, display TEXT NOT NULL, role TEXT NOT NULL,
          salt TEXT NOT NULL, pw_hash TEXT NOT NULL, iterations INTEGER NOT NULL,
          active INTEGER NOT NULL DEFAULT 1, failures INTEGER NOT NULL DEFAULT 0,
          locked_until TEXT, created TEXT NOT NULL, updated TEXT NOT NULL,
          source TEXT NOT NULL DEFAULT 'local', external_id TEXT,
          must_change INTEGER NOT NULL DEFAULT 0, totp_secret TEXT,
          totp_enabled INTEGER NOT NULL DEFAULT 0, totp_last INTEGER NOT NULL DEFAULT 0,
          recovery TEXT NOT NULL DEFAULT '[]');
        CREATE TABLE IF NOT EXISTS sessions(
          token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, created TEXT NOT NULL,
          expires TEXT NOT NULL, last_seen TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit_log(
          id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL,
          action TEXT NOT NULL, resource TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
        CREATE TRIGGER IF NOT EXISTS audit_log_append_only_update
          BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'auditoría inmutable'); END;
        CREATE TRIGGER IF NOT EXISTS audit_log_append_only_delete
          BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'auditoría inmutable'); END;
        CREATE INDEX IF NOT EXISTS ix_sessions_user ON sessions(username);
        """)
    bootstrap_admin()


EVENTOS_DE_SEGURIDAD = ("sesion.", "mfa.", "usuario.", "alcance.", "ajustes.sso", "ajustes.token")


def evento_seguridad(evento: str, **campos) -> None:
    """Escribe un evento de seguridad como una línea JSON en stdout, para el recolector de logs.

    Nunca incluye contraseñas, tokens, cookies ni códigos: quien llama pasa solo identificadores y motivos.
    """
    linea = {"ts": data.now(), "tipo": "seguridad", "evento": evento}
    linea.update({k: v for k, v in campos.items() if v is not None})
    print(json.dumps(linea, ensure_ascii=False, separators=(",", ":")), flush=True)


def audit(actor: str, action: str, resource: str, detail: str = "", con=None) -> None:
    """Registra el evento. Con `con` lo escribe en esa conexión y transacción (lo confirma o deshace quien la abrió)."""
    fila = (data.now(), actor[:64], action[:64], resource[:160], detail[:500])
    if con is not None:
        con.execute("INSERT INTO audit_log(at,actor,action,resource,detail) VALUES(?,?,?,?,?)", fila)
    else:
        with data.connect() as propia:
            propia.execute("INSERT INTO audit_log(at,actor,action,resource,detail) VALUES(?,?,?,?,?)", fila)
    if action.startswith(EVENTOS_DE_SEGURIDAD):
        evento_seguridad(action[:64], actor=actor[:64], recurso=resource[:160], detalle=detail[:200])


def primer_actor(recurso: str, accion: str) -> str | None:
    """Quién hizo primero `accion` sobre `recurso`, según la auditoría."""
    with data.connect() as con:
        fila = con.execute("SELECT actor FROM audit_log WHERE resource=? AND action=? ORDER BY id LIMIT 1",
                           (recurso, accion)).fetchone()
    return fila["actor"] if fila else None


def audit_events(limit: int = 300) -> list[dict]:
    with data.connect() as con:
        rows = con.execute("SELECT id,at,actor,action,resource,detail FROM audit_log "
                           "ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),)).fetchall()
    return [dict(r) for r in rows]


def _hash(password: str, salt: bytes, iterations: int) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()


def _check_password(password: object) -> str:
    if not isinstance(password, str) or not 12 <= len(password) <= 256:
        raise AuthError("La contraseña debe tener entre 12 y 256 caracteres")
    if password.strip() != password or any(ord(c) < 32 for c in password):
        raise AuthError("La contraseña no puede tener espacios al borde ni caracteres de control")
    if password.lower() in CONTRASENAS_COMUNES or len(set(password)) <= 3:
        raise AuthError("La contraseña es demasiado común o previsible: elegí otra")
    return password


# ------------------------------------------------------------------ IP del cliente y límite por IP

def ip_del_cliente(peer: str, xff: str | None, proxies: tuple = ()) -> str:
    """IP del cliente. X-Forwarded-For solo cuenta si el pedido llegó desde un proxy configurado como confiable.

    Se recorre de derecha a izquierda y se toma la primera dirección que no es de un proxy confiable: lo que
    el cliente antepone a la cabecera queda a la izquierda y no puede falsificar la IP registrada.
    """
    if not peer:
        return "local"  # socket Unix (túnel local): no hay IP de origen
    try:
        origen = ipaddress.ip_address(peer)
    except ValueError:
        return peer[:64]
    if not proxies or not xff or not any(origen in red for red in proxies):
        return peer
    for parte in reversed(xff.split(",")):
        try:
            ip = ipaddress.ip_address(parte.strip())
        except ValueError:
            return peer  # cabecera malformada: no se confía
        if not any(ip in red for red in proxies):
            return str(ip)
    return peer


def _ip_bloqueada(ip: str) -> bool:
    limite = time.time() - LOCK_MINUTES * 60
    with _CERROJO_IP:
        recientes = [t for t in _FALLOS_IP.get(ip, ()) if t > limite]
        if recientes:
            _FALLOS_IP[ip] = recientes
        else:
            _FALLOS_IP.pop(ip, None)
        return len(recientes) >= MAX_IP_FAILURES


def _fallo_ip(ip: str) -> None:
    ahora = time.time()
    with _CERROJO_IP:
        if ip not in _FALLOS_IP and len(_FALLOS_IP) >= MAX_IPS_RECORDADAS:
            limite = ahora - LOCK_MINUTES * 60
            for clave in [k for k, v in _FALLOS_IP.items() if not v or v[-1] <= limite]:
                del _FALLOS_IP[clave]
            if len(_FALLOS_IP) >= MAX_IPS_RECORDADAS:
                _FALLOS_IP.pop(next(iter(_FALLOS_IP)))
        _FALLOS_IP.setdefault(ip, []).append(ahora)


# ------------------------------------------------------------------ TOTP (RFC 6238) y códigos de recuperación

def hotp(clave: bytes, contador: int, digitos: int = TOTP_DIGITOS) -> str:
    """HOTP de RFC 4226 con HMAC-SHA1, la base de TOTP."""
    resumen = hmac.new(clave, struct.pack(">Q", contador), hashlib.sha1).digest()
    desplazamiento = resumen[-1] & 0x0F
    numero = struct.unpack(">I", resumen[desplazamiento:desplazamiento + 4])[0] & 0x7FFFFFFF
    return str(numero % 10 ** digitos).zfill(digitos)


def verificar_totp(clave: bytes, codigo: object, ultimo: int = 0, ahora: float | None = None) -> int | None:
    """Contador aceptado si el código es válido (ventana de ±1 paso) y no se usó antes; si no, None."""
    if not isinstance(codigo, str) or not re.fullmatch(r"\d{%d}" % TOTP_DIGITOS, codigo):
        return None
    actual = int((time.time() if ahora is None else ahora) // TOTP_PASO)
    aceptado = None
    for contador in (actual - 1, actual, actual + 1):
        if contador > ultimo and hmac.compare_digest(hotp(clave, contador), codigo):
            aceptado = contador
    return aceptado


def revisar_cifrado_totp() -> None:
    """Aviso de arranque (log del Core, no el de seguridad) sobre el estado del cifrado de los secretos TOTP."""
    with data.connect() as con:
        n = con.execute("SELECT count(*) FROM users WHERE totp_secret IS NOT NULL").fetchone()[0]
        cifrados = con.execute("SELECT count(*) FROM users WHERE totp_secret LIKE ?",
                               (totp_secreto.PREFIJO + "%",)).fetchone()[0]
        ejemplo = con.execute("SELECT totp_secret FROM users WHERE totp_secret LIKE ? LIMIT 1",
                              (totp_secreto.PREFIJO + "%",)).fetchone()
    claros = n - cifrados
    if not totp_secreto.cifrado_disponible():
        if cifrados:
            print("OMEGA auth: ERROR hay %d secretos TOTP cifrados y no hay identidad age utilizable: "
                  "esos usuarios solo pueden ingresar con códigos de recuperación" % cifrados, flush=True)
        print("OMEGA auth: AVISO el secreto TOTP se guarda en CLARO (sin identidad age montada)"
              + (" en %d usuarios" % claros if claros else ""), flush=True)
        return
    if ejemplo:
        try:
            totp_secreto.descifrar(ejemplo[0])
        except totp_secreto.NoDescifrable as exc:
            print("OMEGA auth: ERROR %s; revisá la identidad age montada" % exc, flush=True)
    if claros:
        print("OMEGA auth: %d secretos TOTP en claro se cifrarán cuando cada usuario ingrese" % claros, flush=True)


def _hash_recuperacion(codigo: str) -> str:
    return hashlib.sha256(re.sub(r"[\s-]", "", codigo).lower().encode("utf-8")).hexdigest()


def _nuevos_codigos_recuperacion() -> list[str]:
    return [(lambda t: t[:5] + "-" + t[5:])(secrets.token_hex(5)) for _ in range(CODIGOS_RECUPERACION)]


def _clave_totp(row) -> bytes:
    """Clave TOTP en bytes. Un secreto cifrado que no se puede descifrar falla cerrado: devuelve b"" y no valida."""
    try:
        return base64.b32decode(totp_secreto.descifrar(row["totp_secret"] or ""))
    except totp_secreto.NoDescifrable as exc:
        print("OMEGA auth: %s (usuario %s); el código TOTP no valida, quedan los de recuperación"
              % (exc, row["username"]), file=sys.stderr, flush=True)
    except ValueError:
        pass
    return b""


def _secreto_migrado(row) -> str | None:
    """Valor cifrado para reemplazar un secreto en claro, o None si ya está cifrado o no se puede cifrar."""
    guardado = row["totp_secret"]
    if not guardado or totp_secreto.esta_cifrado(guardado):
        return None
    try:
        return totp_secreto.cifrar(guardado)
    except totp_secreto.SinCifrado:
        return None


def _segundo_factor_valido(row, codigo: object) -> bool:
    """Valida un código TOTP (consumiéndolo) o uno de recuperación (de un solo uso)."""
    if not isinstance(codigo, str) or not 6 <= len(codigo) <= 20:
        return False
    username = row["username"]
    clave = _clave_totp(row)
    contador = verificar_totp(clave, codigo, row["totp_last"]) if clave else None
    if contador is not None:
        migrado = _secreto_migrado(row)  # un secreto en claro se cifra al ingresar, junto con el contador
        with data.connect() as con:
            cambio = con.execute("UPDATE users SET totp_last=?,totp_secret=COALESCE(?,totp_secret) "
                                 "WHERE username=? AND totp_last<? AND totp_secret=?",
                                 (contador, migrado, username, contador, row["totp_secret"])).rowcount
        return bool(cambio)
    candidato = _hash_recuperacion(codigo)
    guardados = json.loads(row["recovery"] or "[]")
    if not any(hmac.compare_digest(candidato, h) for h in guardados):
        return False
    restantes = [h for h in guardados if not hmac.compare_digest(candidato, h)]
    with data.connect() as con:  # comparar y cambiar: dos pedidos a la vez no usan el mismo código
        cambio = con.execute("UPDATE users SET recovery=? WHERE username=? AND recovery=?",
                             (json.dumps(restantes), username, row["recovery"])).rowcount
    if cambio:
        audit(username, "mfa.recuperacion", "login", "quedan %d códigos" % len(restantes))
    return bool(cambio)


def _usuario_local(username: str):
    with data.connect() as con:
        row = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if row is None:
        raise AuthError("Usuario inexistente")
    if row["source"] != "local":
        raise AuthError("La verificación en dos pasos de una cuenta de Entra ID se gestiona en Entra")
    return row


def _secreto_para_guardar(secreto: str) -> str:
    """Cifrado con age si hay identidad. Sin identidad, en claro solo si no hay secretos cifrados (modo local)."""
    try:
        return totp_secreto.cifrar(secreto)
    except totp_secreto.SinCifrado as exc:
        with data.connect() as con:
            hay_cifrados = con.execute("SELECT 1 FROM users WHERE totp_secret LIKE ? LIMIT 1",
                                       (totp_secreto.PREFIJO + "%",)).fetchone()
        if hay_cifrados:  # la identidad se perdió o no está montada: no mezclar formatos ni degradar
            print("OMEGA auth: no se puede dar de alta MFA, hay secretos TOTP cifrados y " + str(exc),
                  file=sys.stderr, flush=True)
            raise AuthError("La verificación en dos pasos no está disponible ahora; avisá a un administrador") from None
        return secreto


def iniciar_mfa(username: str) -> dict:
    """Genera el secreto TOTP pendiente de confirmar; el segundo factor no rige hasta confirmarlo."""
    row = _usuario_local(username)
    if row["totp_enabled"]:
        raise AuthError("La verificación en dos pasos ya está activa")
    secreto = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
    with data.connect() as con:
        con.execute("UPDATE users SET totp_secret=?,totp_last=0 WHERE username=?",
                    (_secreto_para_guardar(secreto), username))
    return {"secret": secreto,
            "otpauth": f"otpauth://totp/{EMISOR_TOTP}:{username}?secret={secreto}&issuer={EMISOR_TOTP}"
                       f"&algorithm=SHA1&digits={TOTP_DIGITOS}&period={TOTP_PASO}"}


def confirmar_mfa(username: str, codigo: object) -> list[str]:
    """Activa el segundo factor con un código válido y devuelve los códigos de recuperación (una sola vez)."""
    row = _usuario_local(username)
    if row["totp_enabled"] or not row["totp_secret"]:
        raise AuthError("Primero iniciá el alta de la verificación en dos pasos")
    clave = _clave_totp(row)
    contador = verificar_totp(clave, codigo, 0) if clave else None
    if contador is None:
        raise AuthError("El código no es válido")
    codigos = _nuevos_codigos_recuperacion()
    with data.connect() as con:
        con.execute("UPDATE users SET totp_enabled=1,totp_last=?,recovery=?,updated=?,"
                    "totp_secret=COALESCE(?,totp_secret) WHERE username=?",
                    (contador, json.dumps([_hash_recuperacion(c) for c in codigos]), data.now(),
                     _secreto_migrado(row), username))
    audit(username, "mfa.alta", username, "TOTP activado")
    return codigos


def _exigir_sin_bloqueo(row, ip: str) -> None:
    """Las rutas de la propia cuenta respetan el mismo bloqueo por usuario y por IP que el login."""
    if _ip_bloqueada(ip) or (row["locked_until"] and row["locked_until"] > data.now()):
        audit(row["username"], "sesion.bloqueada", "cuenta", "ip=" + ip)
        raise AuthError("Demasiados intentos fallidos. Probá de nuevo en unos minutos")


def desactivar_mfa(username: str, password: object, codigo: object, ip: str = "local") -> None:
    row = _usuario_local(username)
    if not row["totp_enabled"]:
        raise AuthError("La verificación en dos pasos no está activa")
    _exigir_sin_bloqueo(row, ip)
    if not isinstance(password, str) or not hmac.compare_digest(
            _hash(password, bytes.fromhex(row["salt"]), row["iterations"]), row["pw_hash"]):
        audit(username, "mfa.fallida", username, "baja con contraseña incorrecta")
        _registrar_fallo(row, ip, "baja de MFA con contraseña incorrecta")
        raise AuthError("La contraseña no es correcta")
    if not _segundo_factor_valido(row, codigo):
        audit(username, "mfa.fallida", username, "baja con código incorrecto")
        _registrar_fallo(row, ip, "baja de MFA con código incorrecto")
        raise AuthError("El código no es válido")
    _borrar_mfa(username)
    audit(username, "mfa.baja", username, "TOTP desactivado por el propio usuario")


def _borrar_mfa(username: str) -> None:
    with data.connect() as con:
        con.execute("UPDATE users SET totp_secret=NULL,totp_enabled=0,totp_last=0,recovery='[]',updated=? "
                    "WHERE username=?", (data.now(), username))


def _check_username(username: object) -> str:
    if not isinstance(username, str) or not USERNAME.fullmatch(username):
        raise AuthError("Usuario inválido: 3 a 32 caracteres en minúscula, números, punto, guion")
    return username


def public_user(row) -> dict:
    return {"username": row["username"], "display": row["display"], "role": row["role"],
            "source": row["source"] if "source" in row.keys() else "local",
            "active": bool(row["active"]), "created": row["created"], "updated": row["updated"],
            "locked": bool(row["locked_until"] and row["locked_until"] > data.now()),
            "mfa": bool(row["totp_enabled"])}


def users() -> list[dict]:
    with data.connect() as con:
        rows = con.execute("SELECT * FROM users ORDER BY username").fetchall()
    return [public_user(r) for r in rows]


def create_user(actor: str, username: object, display: object, role: object,
                password: object, must_change: bool = False) -> dict:
    username = _check_username(username)
    if role not in ROLES:
        raise AuthError("Rol inválido")
    if not isinstance(display, str) or not 2 <= len(display.strip()) <= 80:
        raise AuthError("Nombre visible inválido")
    password = _check_password(password)
    salt = secrets.token_bytes(16)
    with data.connect() as con:
        if con.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            raise AuthError("El usuario ya existe")
        con.execute("INSERT INTO users(username,display,role,salt,pw_hash,iterations,active,"
                    "failures,locked_until,created,updated,must_change) VALUES(?,?,?,?,?,?,1,0,NULL,?,?,?)",
                    (username, " ".join(display.split()), role, salt.hex(),
                     _hash(password, salt, ITERATIONS), ITERATIONS, data.now(), data.now(), int(must_change)))
    audit(actor, "usuario.alta", username, "rol=" + str(role))
    return user(username)


def user(username: str) -> dict | None:
    with data.connect() as con:
        row = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    return public_user(row) if row else None


def update_user(actor: str, username: str, changes: dict) -> dict:
    current = user(username)
    if current is None:
        raise AuthError("Usuario inexistente")
    fields, values, notes = [], [], []
    if "role" in changes:
        if changes["role"] not in ROLES:
            raise AuthError("Rol inválido")
        fields.append("role=?"); values.append(changes["role"]); notes.append("rol=" + changes["role"])
    if "active" in changes:
        if not isinstance(changes["active"], bool):
            raise AuthError("Estado inválido")
        fields.append("active=?"); values.append(int(changes["active"]))
        notes.append("activo=" + str(changes["active"]).lower())
    if "password" in changes and current.get("source", "local") != "local":
        raise AuthError("La contraseña de una cuenta de Entra ID se gestiona en Entra")
    if "password" in changes:
        salt = secrets.token_bytes(16)
        fields += ["salt=?", "pw_hash=?", "iterations=?", "failures=0", "locked_until=NULL"]
        values += [salt.hex(), _hash(_check_password(changes["password"]), salt, ITERATIONS), ITERATIONS]
        notes.append("contraseña restablecida")
    if "mfa" in changes:
        if changes["mfa"] is not False:
            raise AuthError("Solo se puede desactivar la verificación en dos pasos")
        notes.append("verificación en dos pasos desactivada")
    if not fields and "mfa" not in changes:
        raise AuthError("Sin cambios")
    demotes = changes.get("role", current["role"]) != "admin" or changes.get("active") is False
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        if "mfa" in changes:
            fields += ["totp_secret=NULL", "totp_enabled=0", "totp_last=0", "recovery='[]'"]
        if current["role"] == "admin" and demotes:
            admins = con.execute("SELECT count(*) FROM users WHERE role='admin' AND active=1 "
                                 "AND username<>?", (username,)).fetchone()[0]
            if not admins:
                raise AuthError("Debe quedar al menos un administrador activo")
        con.execute("UPDATE users SET " + ",".join(fields) + ",updated=? WHERE username=?",
                    (*values, data.now(), username))
        if "password" in changes or changes.get("active") is False or "role" in changes or "mfa" in changes:
            con.execute("DELETE FROM sessions WHERE username=?", (username,))
    audit(actor, "usuario.cambio", username, ", ".join(notes))
    return user(username)


def _registrar_fallo(row, ip: str, detalle: str) -> None:
    """Cuenta el fallo contra el usuario (bloqueo temporal) y contra la IP, y lo audita."""
    failures = row["failures"] + 1
    locked = None
    if failures >= MAX_FAILURES:
        locked = (datetime.now(timezone.utc) + timedelta(minutes=LOCK_MINUTES)).isoformat()
        failures = 0
    with data.connect() as con:
        con.execute("UPDATE users SET failures=?,locked_until=? WHERE username=?",
                    (failures, locked, row["username"]))
    _fallo_ip(ip)
    audit(row["username"], "sesion.fallida", "login", detalle + " ip=" + ip)


def _falla_sin_cuenta(username: str, password: str, ip: str, detalle: str) -> AuthError:
    # Igualar costo y mensaje para no revelar qué usuarios existen ni de qué tipo son.
    _hash(password, b"omega-usuario-inexistente", ITERATIONS)
    _fallo_ip(ip)
    audit(username[:32] or "-", "sesion.fallida", "login", detalle + " ip=" + ip)
    return AuthError(MENSAJE_LOGIN)


def login(username: object, password: object, ip: str = "local", code: object = None) -> tuple[str, dict]:
    if not isinstance(username, str) or not isinstance(password, str) or len(password) > 256:
        raise AuthError(MENSAJE_LOGIN)
    if _ip_bloqueada(ip):
        audit(username[:32] or "-", "sesion.bloqueada", "login", "demasiados intentos desde ip=" + ip)
        raise AuthError(MENSAJE_LOGIN)
    with data.connect() as con:
        row = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    now = data.now()
    if row is None:
        raise _falla_sin_cuenta(username, password, ip, "usuario inexistente")
    if (row["source"] if "source" in row.keys() else "local") != "local":
        raise _falla_sin_cuenta(username, password, ip, "cuenta de Entra ID: usar SSO")
    if row["locked_until"] and row["locked_until"] > now:
        _hash(password, b"omega-usuario-inexistente", ITERATIONS)
        audit(username, "sesion.bloqueada", "login", "ip=" + ip)
        raise AuthError(MENSAJE_LOGIN)
    valid = hmac.compare_digest(_hash(password, bytes.fromhex(row["salt"]), row["iterations"]),
                                row["pw_hash"])
    if not valid or not row["active"]:
        _registrar_fallo(row, ip, "inactivo" if valid else "credencial inválida")
        raise AuthError(MENSAJE_LOGIN)
    # Desde acá la contraseña es correcta: los mensajes específicos ya no revelan nada a un tercero.
    if sso_enforced() and row["role"] != "admin":
        audit(username, "sesion.fallida", "login", "SSO activo: ingreso local solo para emergencia")
        raise AuthError("Con SSO activo, ingresá con Microsoft Entra ID")
    if row["totp_enabled"]:
        if code is None or code == "":
            raise MfaRequerida("Ingresá el código de verificación en dos pasos")
        if not _segundo_factor_valido(row, code):
            _registrar_fallo(row, ip, "código de verificación inválido")
            raise AuthError(MENSAJE_LOGIN)
    with data.connect() as con:
        con.execute("UPDATE users SET failures=0,locked_until=NULL WHERE username=?", (username,))
        if row["iterations"] < ITERATIONS:  # subir el costo de la clave guardada ahora que se conoce
            salt = secrets.token_bytes(16)
            con.execute("UPDATE users SET salt=?,pw_hash=?,iterations=? WHERE username=?",
                        (salt.hex(), _hash(password, salt, ITERATIONS), ITERATIONS, username))
    token = open_session(username)
    audit(username, "sesion.breakglass" if sso_enforced() else "sesion.inicio", "login", "ip=" + ip)
    return token, session_info(row)


def cambiar_clave(username: str, actual: object, nueva: object, token: str | None = None,
                  ip: str = "local") -> None:
    """Cambio de la propia contraseña: exige la actual, quita el cambio obligatorio y cierra las demás sesiones."""
    row = _usuario_local(username)
    _exigir_sin_bloqueo(row, ip)
    if not isinstance(actual, str) or not hmac.compare_digest(
            _hash(actual, bytes.fromhex(row["salt"]), row["iterations"]), row["pw_hash"]):
        _registrar_fallo(row, ip, "cambio de contraseña con la actual incorrecta")
        raise AuthError("La contraseña actual no es correcta")
    nueva = _check_password(nueva)
    if nueva == actual:
        raise AuthError("La contraseña nueva tiene que ser distinta de la actual")
    salt = secrets.token_bytes(16)
    with data.connect() as con:
        con.execute("UPDATE users SET salt=?,pw_hash=?,iterations=?,must_change=0,failures=0,"
                    "locked_until=NULL,updated=? WHERE username=?",
                    (salt.hex(), _hash(nueva, salt, ITERATIONS), ITERATIONS, data.now(), username))
        con.execute("DELETE FROM sessions WHERE username=? AND token_hash<>?",
                    (username, _token_hash(token or "")))
    audit(username, "usuario.cambio_clave", username, "contraseña propia")


def open_session(username: str) -> str:
    token = secrets.token_urlsafe(32)
    now = data.now()
    expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)).isoformat()
    with data.connect() as con:
        con.execute("DELETE FROM sessions WHERE expires<?", (now,))
        con.execute("INSERT INTO sessions VALUES(?,?,?,?,?)", (_token_hash(token), username, now, expires, now))
    return token


def user_session(username: str) -> dict:
    with data.connect() as con:
        return session_info(con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone())


def sso_enforced() -> bool:
    try:
        from . import oidc
        return oidc.config()["listo"]
    except Exception:
        return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def session_info(row) -> dict:
    return {"username": row["username"], "display": row["display"], "role": row["role"],
            "source": row["source"] if "source" in row.keys() else "local",
            "permissions": sorted(permissions(row["role"])),
            "must_change_password": bool(row["must_change"]), "mfa": bool(row["totp_enabled"])}


def resolve(token: str | None) -> dict | None:
    if not token or len(token) > 100:
        return None
    now = datetime.now(timezone.utc)
    with data.connect() as con:
        row = con.execute(
            "SELECT s.token_hash,s.expires,s.last_seen,u.* FROM sessions s JOIN users u "
            "ON u.username=s.username WHERE s.token_hash=?", (_token_hash(token),)).fetchone()
        if row is None:
            return None
        idle_limit = (now - timedelta(minutes=IDLE_MINUTES)).isoformat()
        if row["expires"] < now.isoformat() or row["last_seen"] < idle_limit or not row["active"]:
            con.execute("DELETE FROM sessions WHERE token_hash=?", (row["token_hash"],))
            return None
        con.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?",
                    (now.isoformat(), row["token_hash"]))
    return session_info(row)


def logout(token: str | None, actor: str) -> None:
    if token:
        with data.connect() as con:
            con.execute("DELETE FROM sessions WHERE token_hash=?", (_token_hash(token),))
        audit(actor, "sesion.cierre", "logout")


def bootstrap_admin() -> None:
    """Alta inicial del administrador desde un Secret montado; solo si no hay usuarios."""
    with data.connect() as con:
        if con.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return
    try:
        password = BOOTSTRAP_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        print("OMEGA auth: sin usuarios y sin Secret de alta inicial; nadie puede iniciar sesión",
              flush=True)
        return
    # La contraseña inicial queda en un archivo: obliga a cambiarla en el primer ingreso.
    create_user("sistema", "admin", "Administración OMEGA", "admin", password, must_change=True)
    print("OMEGA auth: administrador inicial creado desde el Secret montado; "
          "debe cambiar la contraseña en el primer ingreso", flush=True)


def cookie_name(secure: bool = False) -> str:
    return COOKIE_SEGURA if secure else COOKIE


def cookie_header(token: str, secure: bool = False) -> str:
    attrs = [cookie_name(secure) + "=" + token, "Path=/", "HttpOnly", "SameSite=Strict",
             "Max-Age=" + str(SESSION_HOURS * 3600)]
    if secure:
        attrs.append("Secure")
    return "; ".join(attrs)


def clear_cookie_header(secure: bool = False) -> str:
    return cookie_name(secure) + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" + ("; Secure" if secure else "")


def token_from_cookie(header: str | None, secure: bool = False) -> str | None:
    """Solo se lee la cookie con el nombre del modo vigente: con Secure, una omega_sesion sin prefijo no cuenta."""
    for part in (header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == cookie_name(secure) and value:
            return value
    return None


def ensure_user(actor: str, username: str, role: str, password: str) -> dict:
    """Crea el usuario o, si existe, le asigna rol y contraseña y lo reactiva."""
    if user(username) is None:
        return create_user(actor, username, username, role, password)
    return update_user(actor, username, {"role": role, "password": password, "active": True})


def main() -> None:
    """Operación desde la terminal del Pod (recuperación y smokes de despliegue).

    python3 -m omega.auth restablecer USUARIO      < contraseña
    python3 -m omega.auth asegurar USUARIO ROL     < contraseña
    python3 -m omega.auth desactivar USUARIO
    La contraseña llega por stdin para no quedar en la línea de comandos ni en el historial.
    """
    args = sys.argv[1:]
    data.initialize()
    initialize()
    if len(args) == 2 and args[0] == "restablecer":
        update_user("terminal", args[1], {"password": sys.stdin.readline().rstrip("\n"), "active": True})
    elif len(args) == 3 and args[0] == "asegurar":
        ensure_user("terminal", args[1], args[2], sys.stdin.readline().rstrip("\n"))
    elif len(args) == 2 and args[0] == "desactivar":
        update_user("terminal", args[1], {"active": False})
    else:
        raise SystemExit("Uso: restablecer USUARIO | asegurar USUARIO ROL | desactivar USUARIO")
    print(json.dumps({"usuario": args[1], "operacion": args[0]}))


if __name__ == "__main__":
    main()
