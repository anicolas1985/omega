"""Identidad local de OMEGA: usuarios, roles, sesiones y auditoría.

Sin dependencias externas. Contraseñas con PBKDF2-HMAC-SHA256; sesiones aleatorias de las que
solo se guarda el hash. Pensado para reemplazarse por OIDC sin cambiar los permisos por rol.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone

from . import config
from . import data

JERARQUIA = ("lector", "analista", "revisor", "admin")
ROLES = JERARQUIA + ("auditor",)
# En la jerarquía, cada rol incluye los permisos de los anteriores.
PERMISSIONS = {
    "lector": {"leer"},
    "analista": {"evaluar", "catalogo", "arquitectura"},
    "revisor": {"aprobar"},
    "admin": {"usuarios", "auditoria", "ajustes"},
}
# El auditor queda fuera de la jerarquía: lee todo, incluida la auditoría, y no modifica nada.
PERMISOS_ESPECIALES = {"auditor": {"leer", "auditoria"}}
ITERATIONS = 390_000
SESSION_HOURS = 8
IDLE_MINUTES = 60
MAX_FAILURES = 5
LOCK_MINUTES = 10
USERNAME = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
BOOTSTRAP_FILE = config.BOOTSTRAP_ADMIN_FILE
COOKIE = "omega_sesion"


class AuthError(ValueError):
    """Error de autenticación o autorización comunicable al usuario."""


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
          source TEXT NOT NULL DEFAULT 'local', external_id TEXT);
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


def audit(actor: str, action: str, resource: str, detail: str = "") -> None:
    with data.connect() as con:
        con.execute("INSERT INTO audit_log(at,actor,action,resource,detail) VALUES(?,?,?,?,?)",
                    (data.now(), actor[:64], action[:64], resource[:160], detail[:500]))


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
    return password


def _check_username(username: object) -> str:
    if not isinstance(username, str) or not USERNAME.fullmatch(username):
        raise AuthError("Usuario inválido: 3 a 32 caracteres en minúscula, números, punto, guion")
    return username


def public_user(row) -> dict:
    return {"username": row["username"], "display": row["display"], "role": row["role"],
            "source": row["source"] if "source" in row.keys() else "local",
            "active": bool(row["active"]), "created": row["created"], "updated": row["updated"],
            "locked": bool(row["locked_until"] and row["locked_until"] > data.now())}


def users() -> list[dict]:
    with data.connect() as con:
        rows = con.execute("SELECT * FROM users ORDER BY username").fetchall()
    return [public_user(r) for r in rows]


def create_user(actor: str, username: object, display: object, role: object,
                password: object) -> dict:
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
                    "failures,locked_until,created,updated) VALUES(?,?,?,?,?,?,1,0,NULL,?,?)",
                    (username, " ".join(display.split()), role, salt.hex(),
                     _hash(password, salt, ITERATIONS), ITERATIONS, data.now(), data.now()))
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
    if not fields:
        raise AuthError("Sin cambios")
    demotes = changes.get("role", current["role"]) != "admin" or changes.get("active") is False
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        if current["role"] == "admin" and demotes:
            admins = con.execute("SELECT count(*) FROM users WHERE role='admin' AND active=1 "
                                 "AND username<>?", (username,)).fetchone()[0]
            if not admins:
                raise AuthError("Debe quedar al menos un administrador activo")
        con.execute("UPDATE users SET " + ",".join(fields) + ",updated=? WHERE username=?",
                    (*values, data.now(), username))
        if "password" in changes or changes.get("active") is False or "role" in changes:
            con.execute("DELETE FROM sessions WHERE username=?", (username,))
    audit(actor, "usuario.cambio", username, ", ".join(notes))
    return user(username)


def login(username: object, password: object) -> tuple[str, dict]:
    if not isinstance(username, str) or not isinstance(password, str) or len(password) > 256:
        raise AuthError("Usuario o contraseña incorrectos")
    with data.connect() as con:
        row = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    now = data.now()
    if row is None:
        # Igualar costo para no revelar qué usuarios existen.
        _hash(password, b"omega-usuario-inexistente", ITERATIONS)
        audit(username[:32] or "-", "sesion.fallida", "login", "usuario inexistente")
        raise AuthError("Usuario o contraseña incorrectos")
    if (row["source"] if "source" in row.keys() else "local") != "local":
        _hash(password, b"omega-cuenta-sso", ITERATIONS)
        audit(username, "sesion.fallida", "login", "cuenta de Entra ID: usar SSO")
        raise AuthError("Usuario o contraseña incorrectos")
    if sso_enforced() and row["role"] != "admin":
        audit(username, "sesion.fallida", "login", "SSO activo: ingreso local solo para emergencia")
        raise AuthError("Con SSO activo, ingresá con Microsoft Entra ID")
    if row["locked_until"] and row["locked_until"] > now:
        audit(username, "sesion.bloqueada", "login")
        raise AuthError("Usuario bloqueado temporalmente por intentos fallidos")
    valid = hmac.compare_digest(_hash(password, bytes.fromhex(row["salt"]), row["iterations"]),
                                row["pw_hash"])
    if not valid or not row["active"]:
        failures = row["failures"] + 1
        locked = None
        if failures >= MAX_FAILURES:
            locked = (datetime.now(timezone.utc) + timedelta(minutes=LOCK_MINUTES)).isoformat()
            failures = 0
        with data.connect() as con:
            con.execute("UPDATE users SET failures=?,locked_until=? WHERE username=?",
                        (failures, locked, username))
        audit(username, "sesion.fallida", "login", "inactivo" if valid else "credencial inválida")
        raise AuthError("Usuario o contraseña incorrectos")
    with data.connect() as con:
        con.execute("UPDATE users SET failures=0,locked_until=NULL WHERE username=?", (username,))
    token = open_session(username)
    audit(username, "sesion.breakglass" if sso_enforced() else "sesion.inicio", "login")
    return token, session_info(row)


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
            "permissions": sorted(permissions(row["role"]))}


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
    create_user("sistema", "admin", "Administración OMEGA", "admin", password)
    print("OMEGA auth: administrador inicial creado desde el Secret montado", flush=True)


def cookie_header(token: str, secure: bool = False) -> str:
    attrs = [COOKIE + "=" + token, "Path=/", "HttpOnly", "SameSite=Strict",
             "Max-Age=" + str(SESSION_HOURS * 3600)]
    if secure:
        attrs.append("Secure")
    return "; ".join(attrs)


def clear_cookie_header() -> str:
    return COOKIE + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"


def token_from_cookie(header: str | None) -> str | None:
    for part in (header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE and value:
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
