"""Lectura de un formulario multipart/form-data (la subida de un .zip) sin cargarlo en memoria.

Python 3.13 ya no trae el módulo cgi, y el .zip puede pesar cientos de MB: se lee por partes desde el pedido, se
escribe a disco mientras llega y se calcula su sha256 al mismo tiempo.

El token anti-CSRF tiene que ser el primer campo del formulario. Si no está, o no coincide, se corta antes de leer
el archivo: un sitio ajeno no puede hacer que Omega escriba en disco.
"""
from __future__ import annotations

import hashlib
import re
import secrets
from pathlib import Path

BLOQUE = 256 * 1024
LIMITE_CABECERAS = 16 * 1024
LIMITE_CAMPO = 64 * 1024
_NOMBRE = re.compile(r'(?:^|;)\s*name="([^"]*)"', re.I)
_ARCHIVO = re.compile(r'(?:^|;)\s*filename="([^"]*)"', re.I)


class ErrorSubida(Exception):
    """El formulario llegó mal (cortado, demasiado grande, sin archivo)."""


class TokenInvalido(ErrorSubida):
    """Falta el token anti-CSRF, no es el primer campo o no coincide."""


class _Lector:
    """Lee hasta Content-Length y permite devolver lo que se leyó de más."""

    def __init__(self, entrada, largo: int):
        self.entrada, self.quedan, self.devuelto = entrada, largo, b""

    def leer(self) -> bytes:
        if self.devuelto:
            datos, self.devuelto = self.devuelto, b""
            return datos
        if self.quedan <= 0:
            return b""
        datos = self.entrada.read(min(BLOQUE, self.quedan))
        self.quedan -= len(datos)
        return datos

    def devolver(self, datos: bytes) -> None:
        self.devuelto = datos + self.devuelto


def _hasta(lector: _Lector, separador: bytes, escribir, limite: int) -> tuple[int, bool]:
    """Pasa a escribir() todo hasta el separador. Devuelve (bytes, era la última parte)."""
    buffer, total = b"", 0

    def pasar(datos: bytes) -> None:
        nonlocal total
        total += len(datos)
        if total > limite:
            raise ErrorSubida("demasiado grande")
        escribir(datos)

    while True:
        posicion = buffer.find(separador)
        if posicion >= 0:
            resto = buffer[posicion + len(separador):]
            while len(resto) < 2:
                mas = lector.leer()
                if not mas:
                    raise ErrorSubida("el formulario llegó cortado")
                resto += mas
            if resto.startswith((b"--", b"\r\n")):
                pasar(buffer[:posicion])
                if resto.startswith(b"--"):
                    return total, True
                lector.devolver(resto[2:])
                return total, False
            # Se parece a la frontera pero no lo es (sigue otra cosa): es parte del contenido.
            pasar(buffer[:posicion + len(separador)])
            buffer = resto
            continue
        seguro = len(buffer) - len(separador) + 1
        if seguro > 0:
            pasar(buffer[:seguro])
            buffer = buffer[seguro:]
        mas = lector.leer()
        if not mas:
            raise ErrorSubida("el formulario llegó cortado")
        buffer += mas


def _cabeceras(lector: _Lector) -> dict[str, str]:
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        if len(buffer) > LIMITE_CABECERAS:
            raise ErrorSubida("el formulario está mal armado")
        mas = lector.leer()
        if not mas:
            raise ErrorSubida("el formulario llegó cortado")
        buffer += mas
    crudo, resto = buffer.split(b"\r\n\r\n", 1)
    lector.devolver(resto)
    salida = {}
    for linea in crudo.decode("utf-8", "replace").split("\r\n"):
        clave, _, valor = linea.partition(":")
        salida[clave.strip().lower()] = valor.strip()
    return salida


def leer_formulario(entrada, largo: int, frontera: bytes, token: str, carpeta: Path, limite: int,
                    campo_archivo: str = "archivo") -> tuple[dict[str, str], Path, str, str]:
    """Lee el formulario. Devuelve (campos, archivo guardado, nombre original, sha256).

    El archivo queda en `carpeta` con un nombre oculto (.subida-…); quien llama lo borra al terminar. Si algo falla,
    se borra acá.
    """
    if not frontera or len(frontera) > 200:
        raise ErrorSubida("el formulario está mal armado")
    lector = _Lector(entrada, largo)
    separador = b"\r\n--" + frontera
    # El cuerpo empieza con "--frontera\r\n": se le antepone \r\n para buscar siempre el mismo separador.
    lector.devolver(b"\r\n")
    _hasta(lector, separador, lambda _: None, 1024)
    campos: dict[str, str] = {}
    guardado: Path | None = None
    original, resumen = "", ""
    try:
        primera, ultima = True, False
        while not ultima:
            cabeceras = _cabeceras(lector)
            disposicion = cabeceras.get("content-disposition", "")
            nombre = (_NOMBRE.search(disposicion) or [None, ""])[1]
            es_archivo = _ARCHIVO.search(disposicion)
            if primera and (nombre != "token" or es_archivo):
                raise TokenInvalido("falta el token del formulario")
            if es_archivo:
                if nombre != campo_archivo or guardado is not None:
                    raise ErrorSubida("el formulario trae archivos de más")
                if not secrets.compare_digest(campos.get("token", ""), token):
                    raise TokenInvalido("el token del formulario no coincide")
                original = es_archivo.group(1).replace("\\", "/").rsplit("/", 1)[-1]
                guardado = carpeta / f".subida-{secrets.token_hex(8)}.archivo"
                sha = hashlib.sha256()
                with open(guardado, "xb") as salida:
                    def escribir(datos: bytes) -> None:
                        sha.update(datos)
                        salida.write(datos)
                    try:
                        _, ultima = _hasta(lector, separador, escribir, limite)
                    except ErrorSubida as error:
                        if str(error) == "demasiado grande":
                            raise ErrorSubida(f"el archivo pesa más de {limite // 1024 ** 2} MB") from None
                        raise
                resumen = sha.hexdigest()
            else:
                partes: list[bytes] = []
                _, ultima = _hasta(lector, separador, partes.append, LIMITE_CAMPO)
                campos[nombre] = b"".join(partes).decode("utf-8", "replace")
                if primera and not secrets.compare_digest(campos["token"], token):
                    raise TokenInvalido("el token del formulario no coincide")
            primera = False
        if guardado is None or not original:
            raise ErrorSubida("no llegó ningún archivo: elegí un .zip o .tar.gz")
        return campos, guardado, original, resumen
    except BaseException:
        if guardado is not None:
            guardado.unlink(missing_ok=True)
        raise
