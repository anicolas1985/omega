"""Extracción aproximada de endpoints por patrones de código y definiciones OpenAPI.

No es un parser: reconoce las convenciones más comunes de cada framework. Lo que no
reconoce no aparece, en lugar de inventarse.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field
from copy import deepcopy
from pathlib import PurePosixPath


LIMITE_BYTES_ARCHIVO = 1024 * 1024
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
    declaracion: dict | None = field(default=None, compare=False, hash=False)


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
                operation = deepcopy(operaciones[metodo])
                if not isinstance(operation, dict):
                    continue
                if "security" not in operation and "security" in datos:
                    operation["security"] = deepcopy(datos["security"])
                if "parameters" in operaciones:
                    parameters = deepcopy(operaciones["parameters"]) + operation.get("parameters", [])
                    operation["parameters"] = list({(p.get("name"), p.get("in"), p.get("$ref")): p
                                                    for p in parameters}.values())
                declaration = {"version": datos.get("openapi", "3.0.3"), "operation": operation, "components": deepcopy(datos.get("components", {})) if not encontrados else {}}
                encontrados.append(Endpoint(metodo.upper(), _limpiar_ruta(str(ruta)), archivo, 0, "OpenAPI", declaration))
    return encontrados


def extraer_de_openapi_yaml(texto: str, archivo: str) -> list[Endpoint]:
    import yaml
    try:
        if any(isinstance(token, yaml.tokens.AliasToken) for token in yaml.scan(texto)):
            raise ValueError("OpenAPI YAML con aliases no admitidos")
        document = yaml.safe_load(texto)
        # Reject recursive aliases and non-JSON YAML values before preserving the contract.
        import json
        document = json.loads(json.dumps(document))
    except (yaml.YAMLError, ValueError, TypeError, RecursionError) as exc:
        raise ValueError("OpenAPI YAML inválido") from exc
    return extraer_de_openapi_json(document, archivo)
