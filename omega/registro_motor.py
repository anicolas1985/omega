"""Últimas líneas del registro de un motor que falló, listas para mostrar.

El registro sale de un contenedor que corrió código ajeno sobre un repositorio ajeno: se trata como no confiable.
Se quitan los caracteres de control, se tapa todo lo que puede ser un secreto y se acota el tamaño.
Además de lo que tapa el informe (claves con nombre de secreto, valores largos, contraseñas en URL), en un registro
se tapan los argumentos de línea de comandos que llevan un secreto: --password X, --token=X y el -pX del cliente MySQL.
"""
from __future__ import annotations

import re

LINEAS = 25
LARGO_LINEA = 300
LARGO_TOTAL = 3000
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_ARGUMENTO = re.compile(r"(?i)((?<![\w-])--?(?:password|passwd|pass|pwd|token|secret|api[-_]?key|auth[-_]?token)(?:=|\s+))"
                        r"([^\s'\"]+|'[^']*'|\"[^\"]*\")")
# El cliente de MySQL acepta la clave pegada a -p. Solo en líneas de MySQL: en otras, -pthread o -print son opciones.
_MYSQL = re.compile(r"(?i)\b(mysql|mysqldump|mariadb)\b")
# El valor puede ir entre comillas y con espacios: se consume completo para no dejar a la vista el resto.
_MYSQL_P = re.compile(r"""((?<![\w-])-p)("[^"]*"|'[^']*'|\S+)""")


def _argumentos(linea: str) -> str:
    linea = _ARGUMENTO.sub(lambda m: m.group(1) + "*" * 8, linea)
    return _MYSQL_P.sub(lambda m: m.group(1) + "*" * 8, linea) if _MYSQL.search(linea) else linea


def limpiar(texto: str) -> str:
    from .web.informe.estructura import tapar
    texto = _CONTROL.sub("", _ANSI.sub("", str(texto or "")))
    lineas = [tapar(_argumentos(linea.rstrip()), True)[:LARGO_LINEA] for linea in texto.splitlines() if linea.strip()]
    salida = "\n".join(lineas[-LINEAS:])
    return salida[-LARGO_TOTAL:]
