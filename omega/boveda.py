"""Bóveda de secretos genéricos (especificación v1, §3): omega-secrets.enc en el PVC pvc-secrets.

- Un archivo cifrado por entorno (desa y prod tienen PVC e identidad propios). Cifrado con age (X25519 +
  ChaCha20-Poly1305); la identidad maestra llega montada desde un Secret (tmpfs, 0400) y nunca se escribe acá.
- El Core es el único escritor (RBAC del montaje rw); escritura atómica .tmp → fsync → rename → fsync del directorio,
  serializada con un lock. El texto plano solo pasa por tuberías hacia age, nunca por el disco.
- Zero-read: la API devuelve metadatos (alias, kind, env, source_match, created_at, rotated_at, last_test). El valor
  sale solo por valor(), para quien inyecta la credencial en tiempo de ejecución (fuente git*, pruebas curl).
- Auditoría de metadatos: acción CREATE, ROTATE, TEST_OK, TEST_FAIL o DELETE, alias y entorno; nunca el valor.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import subprocess
from contextlib import contextmanager
from pathlib import Path

from . import config, data
from .errores import EntradaInvalida

DIRECTORIO = Path(os.environ.get("OMEGA_BOVEDA_DIR", "/run/omega-boveda"))
IDENTIDAD = Path(os.environ.get("OMEGA_BOVEDA_IDENTIDAD", "/run/omega-boveda-clave/identidad"))
AGE = os.environ.get("OMEGA_AGE", "age")
AGE_KEYGEN = os.environ.get("OMEGA_AGE_KEYGEN", "age-keygen")
ARCHIVO = "omega-secrets.enc"

KINDS = ("git_token", "ssh_key", "basic_auth", "header_token", "api_key", "generic")
LAST_TEST = ("OK", "FAIL", "EXPIRED", "UNVERIFIED")
SOURCE_MATCH = ("git*", "curl", "*")
# «avisos» es de uso interno: solo lo escribe y lo lee omega/avisos.py con el alias reservado. Ni la API de la bóveda
# lo acepta, ni sirve para fuentes git, curls o promoción (valor() lo niega salvo con uso="avisos").
USO_AVISOS = "avisos"
ALIAS_AVISOS = "omega-avisos-webhook"
ALIAS = re.compile(r"[a-z0-9][a-z0-9._-]{1,62}")
MAX_VALOR = 16 * 1024
GIT = re.compile(r"git|github|gitlab|bitbucket|azure-devops-git")


class SinBoveda(RuntimeError):
    """La bóveda no está montada o no se puede descifrar: error técnico, nunca «sin secretos»."""


def entorno() -> str:
    return "omega-" + config.ENTORNO


def _age(args: list[str], entrada: bytes) -> bytes:
    try:
        r = subprocess.run([AGE, *args], input=entrada, capture_output=True, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SinBoveda("No se pudo ejecutar age: " + type(exc).__name__) from None
    if r.returncode != 0:
        raise SinBoveda("age falló: " + r.stderr.decode(errors="replace").strip()[-200:])
    return r.stdout


def _destinatario() -> str:
    try:
        r = subprocess.run([AGE_KEYGEN, "-y", str(IDENTIDAD)], capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SinBoveda("No se pudo leer la identidad de la bóveda: " + type(exc).__name__) from None
    if r.returncode != 0 or not r.stdout.startswith("age1"):
        raise SinBoveda("La identidad de la bóveda no está montada o no es válida")
    return r.stdout.strip()


def _leer() -> dict:
    archivo = DIRECTORIO / ARCHIVO
    if not archivo.exists():
        return {"env": entorno(), "entries": {}}
    contenido = json.loads(_age(["--decrypt", "--identity", str(IDENTIDAD)], archivo.read_bytes()))
    if contenido.get("env") != entorno():
        # Un archivo de otro entorno no se usa aunque la clave lo abra.
        raise SinBoveda("omega-secrets.enc pertenece a otro entorno")
    return contenido


def _escribir(contenido: dict) -> None:
    cifrado = _age(["--encrypt", "--recipient", _destinatario()], json.dumps(contenido).encode())
    temporal = DIRECTORIO / (ARCHIVO + ".tmp")
    fd = os.open(temporal, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, cifrado)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporal, DIRECTORIO / ARCHIVO)
    dfd = os.open(DIRECTORIO, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


@contextmanager
def _transaccion():
    """Lee, deja modificar y escribe de forma atómica, con un único escritor a la vez."""
    if not DIRECTORIO.is_dir():
        raise SinBoveda("pvc-secrets no está montado en " + str(DIRECTORIO))
    with open(DIRECTORIO / ".lock", "a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        contenido = _leer()
        yield contenido
        _escribir(contenido)


def _meta(alias: str, e: dict) -> dict:
    return {"alias": alias, **{k: e[k] for k in ("kind", "env", "source_match", "created_at", "rotated_at", "last_test")}}


def _alias(valor: object) -> str:
    if not isinstance(valor, str) or not ALIAS.fullmatch(valor):
        raise EntradaInvalida("Alias inválido: minúsculas, números, punto, guion o guion bajo (2 a 63)")
    return valor


def _auditar(actor: str, accion: str, alias: str) -> None:
    from . import auth
    auth.audit(actor, "boveda." + accion, alias, json.dumps({"action": accion, "alias": alias, "env": entorno()}))


def listar(source_type: str | None = None) -> list[dict]:
    """Metadatos, nunca valores. Con source_type, solo los compatibles (git* para fuentes git)."""
    if not (DIRECTORIO / ARCHIVO).exists():
        return []
    entradas = _leer()["entries"]
    filas = [_meta(a, e) for a, e in sorted(entradas.items())]
    if source_type:
        buscado = "git*" if GIT.fullmatch(source_type) else "curl"
        filas = [f for f in filas if f["source_match"] in (buscado, "*")]
    return filas


def _reservado(alias: str, source_match: object = None) -> bool:
    return alias == ALIAS_AVISOS or source_match == USO_AVISOS


def definir(actor: str, obj: dict, *, interno: bool = False) -> dict:
    """Alta o rotación. El valor no vuelve en la respuesta; la rotación deja last_test en UNVERIFIED.

    El alias reservado y el uso «avisos» solo se aceptan con interno=True (lo usa omega/avisos.py, nunca la API).
    """
    alias = _alias(obj.get("alias"))
    if not interno and _reservado(alias, obj.get("source_match")):
        raise EntradaInvalida("Ese alias o uso está reservado para OMEGA")
    kind = obj.get("kind")
    if kind not in KINDS:
        raise EntradaInvalida("kind debe ser uno de: " + ", ".join(KINDS))
    valor = obj.get("value")
    if not isinstance(valor, str) or not valor.strip() or len(valor) > MAX_VALOR or "\x00" in valor:
        raise EntradaInvalida(f"El valor es obligatorio y de hasta {MAX_VALOR} caracteres")
    source_match = obj.get("source_match") or ("git*" if kind in ("git_token", "ssh_key") else "curl")
    if source_match not in SOURCE_MATCH + ((USO_AVISOS,) if interno else ()):
        raise EntradaInvalida("source_match debe ser uno de: " + ", ".join(SOURCE_MATCH))
    ahora = data.now()
    with _transaccion() as contenido:
        previa = contenido["entries"].get(alias)
        if previa and previa["kind"] != kind:
            raise EntradaInvalida("Para cambiar el kind, borrá el alias y crealo de nuevo")
        contenido["entries"][alias] = {
            "kind": kind, "env": entorno(), "source_match": source_match, "value": valor,
            "created_at": previa["created_at"] if previa else ahora, "rotated_at": ahora if previa else None,
            "last_test": "UNVERIFIED"}
        meta = _meta(alias, contenido["entries"][alias])
    _auditar(actor, "ROTATE" if previa else "CREATE", alias)
    return meta


def referencias(alias: str) -> list[str]:
    """Programaciones activas que usan el alias: impiden borrarlo."""
    with data.connect() as con:
        if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schedules'").fetchone():
            return []
        filas = con.execute("SELECT id, payload FROM schedules WHERE state='active'").fetchall()
    return [f["id"] for f in filas if json.loads(f["payload"]).get("secret_alias") == alias]


def borrar(actor: str, alias: str, confirmar: object, *, interno: bool = False) -> dict:
    alias = _alias(alias)
    if not interno and alias == ALIAS_AVISOS:
        raise EntradaInvalida("Ese alias es de OMEGA: se quita desde Ajustes > Avisos")
    if confirmar != alias:
        raise EntradaInvalida("Para borrar, confirmá escribiendo el alias")
    usadas = referencias(alias)
    if usadas:
        raise EntradaInvalida("El alias lo usan programaciones activas: " + ", ".join(usadas))
    with _transaccion() as contenido:
        if contenido["entries"].pop(alias, None) is None:
            raise KeyError(alias)
    _auditar(actor, "DELETE", alias)
    return {"alias": alias, "borrado": True}


def valor(alias: str, source_type: str | None = None, uso: str | None = None) -> tuple[str, dict]:
    """Valor y metadatos para inyectar en memoria. Falla si no existe, si no es del entorno o si no es compatible.

    Un alias de uso «avisos» solo se entrega a quien lo pide con uso="avisos"."""
    entradas = _leer()["entries"]
    e = entradas.get(_alias(alias))
    if e is None:
        raise KeyError(alias)
    if e["source_match"] == USO_AVISOS and uso != USO_AVISOS:
        raise EntradaInvalida("El alias es de uso interno de OMEGA")
    if source_type and GIT.fullmatch(source_type) and e["source_match"] not in ("git*", "*"):
        raise EntradaInvalida("El alias no es compatible con fuentes git*")
    return e["value"], _meta(alias, e)


def marcar(alias: str, resultado: str) -> dict:
    with _transaccion() as contenido:
        e = contenido["entries"].get(alias)
        if e is None:
            raise KeyError(alias)
        e["last_test"] = resultado
        return _meta(alias, e)


def _probar_formato(kind: str, v: str) -> str:
    if kind == "ssh_key":
        return "OK" if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", v) else "FAIL"
    if kind == "basic_auth":
        return "OK" if ":" in v else "FAIL"
    return "OK" if re.fullmatch(r"[\x21-\x7e]{8,}", v.strip()) else "FAIL"


def probar(actor: str, alias: str, obj: dict) -> dict:
    """Prueba según el kind: git ls-remote en memoria para git_token; formato y presencia para el resto."""
    v, meta = valor(alias)
    if meta["kind"] == "git_token":
        objetivo = obj.get("target")
        if not isinstance(objetivo, str) or not objetivo:
            raise EntradaInvalida("Para probar un git_token indicá el repositorio (target)")
        from .web import git_source
        resultado = git_source.ls_remote(objetivo, v)
    else:
        resultado = _probar_formato(meta["kind"], v)
    meta = marcar(alias, resultado)
    _auditar(actor, "TEST_OK" if resultado == "OK" else "TEST_FAIL", alias)
    return meta
