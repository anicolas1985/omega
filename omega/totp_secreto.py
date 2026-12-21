"""Cifrado en reposo del secreto TOTP (columna users.totp_secret) con la identidad age de la bóveda.

- Formato versionado: ``age-v1:`` + base64 (una línea) del archivo binario que produce ``age -r <destinatario>``.
  Un secreto TOTP en claro es base32 y nunca contiene «:», así que el prefijo distingue los dos formatos sin ambigüedad.
- Se cifra con el destinatario público (``age-keygen -y``): al guardar no se pasa la clave privada a ningún subproceso.
  Se descifra con ``age --decrypt -i <identidad>`` solo al verificar un código.
- Misma identidad, binarios y variables que omega/boveda.py (OMEGA_BOVEDA_IDENTIDAD, OMEGA_AGE, OMEGA_AGE_KEYGEN).
- El texto plano solo pasa por stdin/stdout de age: nunca por argumentos, archivos temporales, logs ni errores.
- Fallar cerrado: un secreto cifrado que no se puede descifrar nunca se degrada a texto claro.
"""
from __future__ import annotations

import base64
import subprocess
from pathlib import Path

from . import boveda

PREFIJO = "age-v1:"


class SinCifrado(RuntimeError):
    """No hay identidad o age para cifrar. El mensaje no lleva datos sensibles."""


class NoDescifrable(RuntimeError):
    """Un secreto cifrado no se pudo descifrar (identidad faltante, rotada o corrupta, o age ausente)."""


_destinatarios: dict[tuple, str] = {}


def esta_cifrado(valor: object) -> bool:
    return isinstance(valor, str) and valor.startswith(PREFIJO)


def destinatario(identidad: Path | None = None) -> str:
    """Destinatario público de la identidad (cacheado por ruta, tamaño y fecha de modificación)."""
    identidad = Path(identidad or boveda.IDENTIDAD)
    try:
        st = identidad.stat()
    except OSError:
        raise SinCifrado("La identidad age no está montada") from None
    clave = (str(identidad), boveda.AGE_KEYGEN, st.st_mtime_ns, st.st_size)
    if clave in _destinatarios:
        return _destinatarios[clave]
    try:
        r = subprocess.run([boveda.AGE_KEYGEN, "-y", str(identidad)], capture_output=True, text=True,
                           timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SinCifrado("No se pudo ejecutar age-keygen: " + type(exc).__name__) from None
    if r.returncode != 0 or not r.stdout.startswith("age1"):
        raise SinCifrado("La identidad age no es válida")
    _destinatarios[clave] = r.stdout.strip()
    return _destinatarios[clave]


def cifrado_disponible() -> bool:
    try:
        destinatario()
    except SinCifrado:
        return False
    return True


def cifrar(secreto: str, dest: str | None = None) -> str:
    """Devuelve el secreto cifrado con el prefijo de formato. Lanza SinCifrado si no se puede."""
    dest = dest or destinatario()
    try:
        r = subprocess.run([boveda.AGE, "-r", dest], input=secreto.encode("ascii"), capture_output=True,
                           timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SinCifrado("No se pudo ejecutar age: " + type(exc).__name__) from None
    if r.returncode != 0 or not r.stdout:
        raise SinCifrado("age no pudo cifrar el secreto")
    return PREFIJO + base64.b64encode(r.stdout).decode("ascii")


def descifrar(valor: str, identidad: Path | None = None) -> str:
    """Secreto en claro (base32) de un valor guardado; si no tiene prefijo ya está en claro.

    Con prefijo lanza NoDescifrable ante cualquier falla: la salida de age no se incluye en el mensaje.
    """
    if not esta_cifrado(valor):
        return valor
    identidad = Path(identidad or boveda.IDENTIDAD)
    try:
        binario = base64.b64decode(valor[len(PREFIJO):], validate=True)
        r = subprocess.run([boveda.AGE, "--decrypt", "-i", str(identidad)], input=binario,
                           capture_output=True, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        raise NoDescifrable("No se pudo descifrar el secreto TOTP: " + type(exc).__name__) from None
    if r.returncode != 0:
        raise NoDescifrable("age no pudo descifrar el secreto TOTP (identidad faltante, rotada o dato corrupto)")
    try:
        return r.stdout.decode("ascii").strip()
    except UnicodeDecodeError:
        raise NoDescifrable("El secreto TOTP descifrado no es válido") from None
