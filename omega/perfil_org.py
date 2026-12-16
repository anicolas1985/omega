"""Perfil de reglas por organización (reglas_org.yml): carga y validación estricta.

El equipo declara sus propios envoltorios, fuentes y sanitizadores como reglas de Semgrep. Las reglas son
declarativas, pero igual se validan antes de entregarlas al motor: tamaño, estructura, claves permitidas,
lenguajes, ids con prefijo propio y límites de patrones y regex.

El archivo se escribe en JSON, que es un subconjunto válido de YAML y lo lee Semgrep sin cambios. Así se
valida con la biblioteca estándar (el runtime de OMEGA no trae PyYAML) y se evitan anclas, alias y etiquetas
de YAML, que permiten expandir un archivo chico en uno enorme. Las claves repetidas se rechazan.

Un perfil inválido nunca rompe el escaneo base: `preparar` informa los errores por stderr y entrega un
archivo sin reglas.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MAX_BYTES = 64 * 1024
MAX_REGLAS = 50
MAX_PROFUNDIDAD = 12
MAX_NODOS_POR_REGLA = 300
MAX_PATRON = 1000
MAX_REGEX = 200
MAX_MENSAJE = 500
MAX_VALOR_METADATA = 200
PREFIJO_ID = "org."

VACIO = b'{"rules": []}\n'

LENGUAJES = frozenset({"java", "csharp", "js", "javascript", "ts", "typescript", "python"})
SEVERIDADES = frozenset({"INFO", "WARNING", "ERROR"})
MODOS = frozenset({"search", "taint"})
CLAVES_REGLA = frozenset({"id", "languages", "severity", "message", "mode", "metadata",
                          "pattern", "patterns", "pattern-either",
                          "pattern-sources", "pattern-sanitizers", "pattern-sinks"})
CLAVES_TAINT = ("pattern-sources", "pattern-sanitizers", "pattern-sinks")
CLAVES_BUSQUEDA = ("pattern", "patterns", "pattern-either")
CLAVES_METADATA = frozenset({"category", "cwe", "owasp", "confidence", "cobertura", "technology"})
CADENAS = frozenset({"pattern", "pattern-not", "pattern-inside", "pattern-not-inside"})
LISTAS = frozenset({"patterns", "pattern-either"})
CLAVES_NODO = CADENAS | LISTAS | {"metavariable-regex", "focus-metavariable", "by-side-effect", "exact"}
# Claves de Semgrep que se rechazan por nombre, con el motivo, para dar un mensaje claro.
PROHIBIDAS = {
    "fix": "reescribe código", "fix-regex": "reescribe código", "pattern-regex": "regex sobre todo el texto",
    "pattern-not-regex": "regex sobre todo el texto", "metavariable-pattern": "no permitida",
    "metavariable-comparison": "evalúa expresiones", "metavariable-analysis": "no permitida",
    "pattern-propagators": "no permitida", "paths": "alcance fijado por OMEGA", "options": "no permitida",
    "join": "no permitida", "r2c-internal-project-depends-on": "no permitida",
}
ID = re.compile(r"^org\.[a-z0-9][a-z0-9._-]{2,79}$")
METAVARIABLE = re.compile(r"^\$[A-Z][A-Z0-9_]{0,30}$")
# Cuantificador sobre un grupo que ya contiene uno: (a+)+, (a*)*, (a{1,9})+ y similares.
REGEX_ANIDADA = re.compile(r"[+*}]\)[+*{?]")
REGEX_AVANZADA = re.compile(r"\(\?[=!<]|\\[1-9]")


class PerfilInvalido(ValueError):
    """El perfil no cumple el formato. `errores` lista cada problema, con su ruta dentro del documento."""

    def __init__(self, errores: list[str]):
        super().__init__("; ".join(errores))
        self.errores = errores


def _sin_repetidas(pares):
    resultado = {}
    for clave, valor in pares:
        if clave in resultado:
            raise ValueError(f"clave repetida: {clave}")
        resultado[clave] = valor
    return resultado


def _texto(valor, ruta, maximo, errores) -> bool:
    if not isinstance(valor, str) or not valor.strip():
        errores.append(f"{ruta}: debe ser un texto no vacío")
    elif len(valor) > maximo:
        errores.append(f"{ruta}: supera {maximo} caracteres")
    elif "\x00" in valor:
        errores.append(f"{ruta}: contiene caracteres nulos")
    else:
        return True
    return False


def _regex(valor, ruta, errores) -> None:
    if not _texto(valor, ruta, MAX_REGEX, errores):
        return
    if REGEX_ANIDADA.search(valor) or REGEX_AVANZADA.search(valor):
        errores.append(f"{ruta}: regex con cuantificadores anidados, anticipaciones o referencias (riesgo de backtracking)")
        return
    try:
        re.compile(valor)
    except re.error as e:
        errores.append(f"{ruta}: regex inválida ({e})")


def _nodo(nodo, ruta, profundidad, cuenta, errores) -> None:
    cuenta[0] += 1
    if cuenta[0] > MAX_NODOS_POR_REGLA:
        if cuenta[0] == MAX_NODOS_POR_REGLA + 1:
            errores.append(f"{ruta}: la regla supera {MAX_NODOS_POR_REGLA} patrones")
        return
    if profundidad > MAX_PROFUNDIDAD:
        errores.append(f"{ruta}: anidamiento superior a {MAX_PROFUNDIDAD} niveles")
        return
    if not isinstance(nodo, dict) or not nodo:
        errores.append(f"{ruta}: debe ser un objeto con un patrón")
        return
    for clave, valor in nodo.items():
        sub = f"{ruta}.{clave}"
        if clave in PROHIBIDAS:
            errores.append(f"{sub}: clave no permitida ({PROHIBIDAS[clave]})")
        elif clave not in CLAVES_NODO:
            errores.append(f"{sub}: clave no permitida")
        elif clave in CADENAS:
            _texto(valor, sub, MAX_PATRON, errores)
        elif clave in LISTAS:
            if not isinstance(valor, list) or not valor:
                errores.append(f"{sub}: debe ser una lista no vacía")
            else:
                for i, hijo in enumerate(valor):
                    _nodo(hijo, f"{sub}[{i}]", profundidad + 1, cuenta, errores)
        elif clave == "metavariable-regex":
            if not isinstance(valor, dict) or set(valor) != {"metavariable", "regex"}:
                errores.append(f"{sub}: requiere exactamente metavariable y regex")
            else:
                if not isinstance(valor["metavariable"], str) or not METAVARIABLE.match(valor["metavariable"]):
                    errores.append(f"{sub}.metavariable: debe ser una metavariable como $X")
                _regex(valor["regex"], f"{sub}.regex", errores)
        elif clave == "focus-metavariable":
            if not isinstance(valor, str) or not METAVARIABLE.match(valor):
                errores.append(f"{sub}: debe ser una metavariable como $X")
        elif not isinstance(valor, bool):
            errores.append(f"{sub}: debe ser verdadero o falso")


def _lista_nodos(valor, ruta, errores, cuenta) -> None:
    if not isinstance(valor, list) or not valor:
        errores.append(f"{ruta}: debe ser una lista no vacía")
        return
    for i, nodo in enumerate(valor):
        _nodo(nodo, f"{ruta}[{i}]", 1, cuenta, errores)


def _metadata(valor, ruta, errores) -> None:
    if not isinstance(valor, dict):
        errores.append(f"{ruta}: debe ser un objeto")
        return
    for clave, v in valor.items():
        if clave not in CLAVES_METADATA:
            errores.append(f"{ruta}.{clave}: clave no permitida")
        elif not isinstance(v, str) or len(v) > MAX_VALOR_METADATA:
            errores.append(f"{ruta}.{clave}: debe ser un texto de hasta {MAX_VALOR_METADATA} caracteres")


def _regla(regla, i, ids, errores) -> None:
    ruta = f"rules[{i}]"
    if not isinstance(regla, dict):
        errores.append(f"{ruta}: debe ser un objeto")
        return
    for clave in regla:
        if clave in PROHIBIDAS:
            errores.append(f"{ruta}.{clave}: clave no permitida ({PROHIBIDAS[clave]})")
        elif clave not in CLAVES_REGLA:
            errores.append(f"{ruta}.{clave}: clave no permitida")
    identificador = regla.get("id")
    if not isinstance(identificador, str) or not ID.match(identificador):
        errores.append(f"{ruta}.id: debe empezar con '{PREFIJO_ID}' y usar minúsculas, números, punto, guion o guion bajo (3 a 80)")
    elif identificador in ids:
        errores.append(f"{ruta}.id: repetido ({identificador})")
    else:
        ids.add(identificador)
    lenguajes = regla.get("languages")
    if not isinstance(lenguajes, list) or not lenguajes or len(lenguajes) > len(LENGUAJES) or \
            any(l not in LENGUAJES for l in lenguajes if isinstance(l, str)) or \
            any(not isinstance(l, str) for l in lenguajes):
        errores.append(f"{ruta}.languages: lista de lenguajes entre {', '.join(sorted(LENGUAJES))}")
    if regla.get("severity") not in SEVERIDADES:
        errores.append(f"{ruta}.severity: debe ser INFO, WARNING o ERROR")
    _texto(regla.get("message"), f"{ruta}.message", MAX_MENSAJE, errores)
    if "metadata" in regla:
        _metadata(regla["metadata"], f"{ruta}.metadata", errores)
    modo = regla.get("mode", "search")
    cuenta = [0]
    if modo not in MODOS:
        errores.append(f"{ruta}.mode: debe ser search o taint")
    elif modo == "taint":
        for clave in CLAVES_BUSQUEDA:
            if clave in regla:
                errores.append(f"{ruta}.{clave}: no se usa en reglas taint")
        for clave in ("pattern-sources", "pattern-sinks"):
            if clave not in regla:
                errores.append(f"{ruta}.{clave}: obligatorio en reglas taint")
        for clave in CLAVES_TAINT:
            if clave in regla:
                _lista_nodos(regla[clave], f"{ruta}.{clave}", errores, cuenta)
    else:
        for clave in CLAVES_TAINT:
            if clave in regla:
                errores.append(f"{ruta}.{clave}: solo se usa con mode: taint")
        presentes = [c for c in CLAVES_BUSQUEDA if c in regla]
        if len(presentes) != 1:
            errores.append(f"{ruta}: requiere exactamente uno entre pattern, patterns y pattern-either")
        else:
            _nodo({presentes[0]: regla[presentes[0]]}, ruta, 1, cuenta, errores)


def validar(contenido: bytes) -> dict:
    """Devuelve el documento si es válido; si no, lanza PerfilInvalido con todos los errores."""
    if len(contenido) > MAX_BYTES:
        raise PerfilInvalido([f"el archivo pesa {len(contenido)} bytes y el máximo es {MAX_BYTES}"])
    try:
        documento = json.loads(contenido.decode("utf-8"), object_pairs_hook=_sin_repetidas)
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise PerfilInvalido([f"no es JSON válido en UTF-8 ({e})"]) from None
    if not isinstance(documento, dict) or set(documento) != {"rules"}:
        raise PerfilInvalido(["el documento debe ser un objeto con la única clave 'rules'"])
    reglas = documento["rules"]
    if not isinstance(reglas, list) or not reglas:
        raise PerfilInvalido(["rules: debe ser una lista con al menos una regla"])
    if len(reglas) > MAX_REGLAS:
        raise PerfilInvalido([f"rules: {len(reglas)} reglas y el máximo es {MAX_REGLAS}"])
    errores: list[str] = []
    ids: set[str] = set()
    for i, regla in enumerate(reglas):
        _regla(regla, i, ids, errores)
    if errores:
        raise PerfilInvalido(errores[:50])
    return documento


def preparar(ruta: Path | None) -> bytes:
    """Contenido de /salida/reglas_org.yml: el perfil validado, o un archivo sin reglas si no hay perfil
    o es inválido. Nunca lanza: el escaneo base sigue igual."""
    if not ruta:
        return VACIO
    try:
        if ruta.is_symlink() or not ruta.is_file():
            raise PerfilInvalido([f"{ruta} no es un archivo regular"])
        with ruta.open("rb") as f:
            contenido = f.read(MAX_BYTES + 1)
        validar(contenido)
        return contenido
    except PerfilInvalido as e:
        print("Perfil de la organización rechazado, se escanea sin él:", file=sys.stderr)
        for error in e.errores:
            print("  - " + error, file=sys.stderr)
    except OSError as e:
        print(f"Perfil de la organización ilegible, se escanea sin él: {e.strerror}", file=sys.stderr)
    return VACIO
