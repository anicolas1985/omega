"""Extracción aproximada de endpoints por patrones de código y definiciones OpenAPI.

No es un parser: reconoce las convenciones más comunes de cada framework. Lo que no
reconoce no aparece, en lugar de inventarse.
"""
from __future__ import annotations

import json
import re
from bisect import bisect_right
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

from .archivos import leer_texto
from .errores import ArchivoDemasiadoGrande

LIMITE_BYTES_ARCHIVO = 1024 * 1024
LIMITE_ARCHIVOS = 50_000
LIMITE_ENDPOINTS = 5000
LIMITE_RUTA = 200
METODOS = ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD")


@dataclass(frozen=True)
class Endpoint:
    metodo: str
    ruta: str
    archivo: str
    linea: int
    origen: str


# (extensiones, framework, patrón, grupo del método o None, método fijo)
_PATRONES = [
    ((".java", ".kt"), "Spring",
     re.compile(r'@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*"([^"]*)"'), 1, None),
    ((".java", ".kt"), "JAX-RS", re.compile(r'@Path\(\s*"([^"]+)"\s*\)'), None, "ANY"),
    ((".js", ".mjs", ".cjs", ".ts"), "Express",
     re.compile(r"""\b(?:app|router|server|api|routes?)\.(get|post|put|patch|delete|all)\s*\(\s*['"`]([^'"`]+)['"`]"""), 1, None),
    ((".ts",), "NestJS", re.compile(r"""@(Get|Post|Put|Patch|Delete)\(\s*['"]([^'"]*)['"]"""), 1, None),
    ((".py",), "Flask", re.compile(r"""@\w+\.route\(\s*['"]([^'"]+)['"]"""), None, "ANY"),
    ((".py",), "FastAPI", re.compile(r"""@\w+\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]"""), 1, None),
    ((".cs",), "ASP.NET", re.compile(r'\[Http(Get|Post|Put|Patch|Delete)\(\s*"([^"]*)"'), 1, None),
    ((".cs",), "ASP.NET", re.compile(r'\[Route\(\s*"([^"]+)"'), None, "ANY"),
    ((".go",), "Go", re.compile(r'\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\(\s*"(/[^"]*)"'), 1, None),
    ((".go",), "Go", re.compile(r'HandleFunc\(\s*"(/[^"]*)"'), None, "ANY"),
    ((".php",), "Laravel", re.compile(r"""Route::(get|post|put|patch|delete|any)\(\s*['"]([^'"]+)['"]"""), 1, None),
]
_DJANGO = re.compile(r"""\b(?:re_)?path\(\s*r?['"]([^'"]*)['"]""")
_RAILS = re.compile(r"""^\s*(get|post|put|patch|delete)\s+['"]([^'"]+)['"]""", re.MULTILINE)
_EXT_CODIGO = frozenset(ext for exts, *_ in _PATRONES for ext in exts) | {".rb"}

_YAML_CLAVE_RUTA = re.compile(r"""^(\s+)(['"]?)(/[^'"]*?)\2\s*:\s*$""")
_YAML_METODO = re.compile(r"^(\s+)(get|post|put|patch|delete|options|head)\s*:")


def _numerador_lineas(texto: str):
    inicios = [0] + [i + 1 for i, c in enumerate(texto) if c == "\n"]
    return lambda posicion: bisect_right(inicios, posicion)


def _limpiar_ruta(ruta: str) -> str:
    ruta = ruta.strip()
    if not ruta.startswith("/"):
        ruta = "/" + ruta
    return ruta[:LIMITE_RUTA]


def extraer_de_codigo(texto: str, archivo: str) -> list[Endpoint]:
    ruta_archivo = PurePosixPath(archivo)
    extension = ruta_archivo.suffix.lower()
    linea_de = _numerador_lineas(texto)
    encontrados: list[Endpoint] = []

    for extensiones, framework, patron, grupo_metodo, metodo_fijo in _PATRONES:
        if extension not in extensiones:
            continue
        for coincidencia in patron.finditer(texto):
            metodo = metodo_fijo or coincidencia.group(grupo_metodo).upper()
            if metodo in ("REQUEST", "ALL"):
                metodo = "ANY"
            ruta = coincidencia.group(coincidencia.lastindex)
            encontrados.append(Endpoint(metodo, _limpiar_ruta(ruta), archivo, linea_de(coincidencia.start()), framework))

    if extension == ".py" and ruta_archivo.name == "urls.py":
        for coincidencia in _DJANGO.finditer(texto):
            encontrados.append(Endpoint("ANY", _limpiar_ruta(coincidencia.group(1)), archivo, linea_de(coincidencia.start()), "Django"))
    if extension == ".rb" and ruta_archivo.name == "routes.rb":
        for coincidencia in _RAILS.finditer(texto):
            encontrados.append(Endpoint(coincidencia.group(1).upper(), _limpiar_ruta(coincidencia.group(2)), archivo,
                                        linea_de(coincidencia.start()), "Rails"))
    return encontrados


def extraer_de_openapi_json(datos: object, archivo: str) -> list[Endpoint]:
    if not isinstance(datos, dict) or not isinstance(datos.get("paths"), dict):
        return []
    encontrados = []
    for ruta, operaciones in datos["paths"].items():
        if not isinstance(operaciones, dict):
            continue
        for metodo in operaciones:
            if isinstance(metodo, str) and metodo.upper() in METODOS:
                encontrados.append(Endpoint(metodo.upper(), _limpiar_ruta(str(ruta)), archivo, 0, "OpenAPI"))
    return encontrados


def extraer_de_openapi_yaml(texto: str, archivo: str) -> list[Endpoint]:
    encontrados: list[Endpoint] = []
    dentro_de_paths = False
    sangria_ruta: int | None = None
    ruta_actual: tuple[str, int] | None = None

    for numero, linea in enumerate(texto.splitlines(), start=1):
        if not linea.strip() or linea.lstrip().startswith("#"):
            continue
        if not linea[0].isspace():
            dentro_de_paths = linea.rstrip().startswith("paths:")
            ruta_actual = None
            continue
        if not dentro_de_paths:
            continue
        sangria = len(linea) - len(linea.lstrip())
        clave = _YAML_CLAVE_RUTA.match(linea)
        if clave and (sangria_ruta is None or sangria == sangria_ruta):
            sangria_ruta = sangria
            ruta_actual = (clave.group(3), numero)
            continue
        metodo = _YAML_METODO.match(linea)
        if metodo and ruta_actual and sangria_ruta is not None and len(metodo.group(1)) > sangria_ruta:
            encontrados.append(Endpoint(metodo.group(2).upper(), _limpiar_ruta(ruta_actual[0]), archivo, numero, "OpenAPI"))
    return encontrados


def extraer_endpoints(raiz: Path, rutas: list[str], openapi: tuple[str, ...]) -> list[Endpoint]:
    encontrados: list[Endpoint] = []
    candidatos = [r for r in rutas if PurePosixPath(r).suffix.lower() in _EXT_CODIGO][:LIMITE_ARCHIVOS]
    for relativa in candidatos + list(openapi):
        ruta = raiz / relativa
        if ruta.is_symlink() or not ruta.is_file():
            continue
        try:
            texto = leer_texto(ruta, LIMITE_BYTES_ARCHIVO)
        except ArchivoDemasiadoGrande:
            continue
        if relativa in openapi:
            encontrados.extend(_desde_openapi(texto, relativa))
        else:
            encontrados.extend(extraer_de_codigo(texto, relativa))
        if len(encontrados) >= LIMITE_ENDPOINTS:
            return encontrados[:LIMITE_ENDPOINTS]
    return encontrados


def _desde_openapi(texto: str, archivo: str) -> list[Endpoint]:
    if archivo.lower().endswith(".json"):
        try:
            return extraer_de_openapi_json(json.loads(texto), archivo)
        except json.JSONDecodeError:
            return []
    return extraer_de_openapi_yaml(texto, archivo)


def endpoint_a_dict(endpoint: Endpoint) -> dict:
    return asdict(endpoint)


def endpoint_desde_dict(datos: dict) -> Endpoint:
    return Endpoint(
        metodo=str(datos["metodo"]), ruta=str(datos["ruta"]), archivo=str(datos["archivo"]),
        linea=int(datos.get("linea", 0)), origen=str(datos.get("origen", "")),
    )
