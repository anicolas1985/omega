"""Extracción aproximada de endpoints por patrones de código y definiciones OpenAPI.

No es un parser: reconoce las convenciones más comunes de cada framework. Lo que no
reconoce no aparece, en lugar de inventarse.
"""
from __future__ import annotations

import json
import re
from bisect import bisect_right
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
from zipfile import ZipFile
from io import BytesIO

from . import data, flow_evidence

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


MANIFIESTOS = {
    "pom.xml": "Java", "build.gradle": "Java", "build.gradle.kts": "Kotlin", "package.json": "JavaScript",
    "go.mod": "Go", "requirements.txt": "Python", "pyproject.toml": "Python", "setup.py": "Python",
    "Pipfile": "Python", "Gemfile": "Ruby", "composer.json": "PHP", "Cargo.toml": "Rust",
}
CARPETAS_PRUEBA = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|cypress|testing|src/test)(/|$)", re.I)
CARPETAS_FRONT = re.compile(r"(^|/)(frontend|front|web|ui|client|webapp|public|static|resources/static)(/|$)", re.I)
CARPETAS_INFRA = re.compile(r"(^|/)(terraform|infra|infrastructure|k8s|kubernetes|helm|charts|deploy|okteto|\.github)(/|$)", re.I)
EXT_INFRA = (".tf", ".tfvars")


def _nombre_parte(carpeta: str, lenguaje: str, tipo: str) -> str:
    base = carpeta.split("/")[-1] if carpeta else ""
    nombres = {"app": "Aplicación", "frontend": "Frontend web", "pruebas": "Pruebas", "infra": "Infraestructura",
               "herramientas": "Herramientas"}
    titulo = nombres[tipo]
    return f"{titulo} {lenguaje}" + (f" · {base}" if base and tipo in ("herramientas", "app", "pruebas") else "")


def detectar_partes(rutas: list[str]) -> list[dict]:
    """Agrupa el repo en partes a partir de los manifiestos (pom.xml, package.json, go.mod...)."""
    manifiestos: dict[str, str] = {}
    for ruta in rutas:
        p = PurePosixPath(ruta)
        if p.name in MANIFIESTOS and "node_modules" not in p.parts:
            carpeta = str(p.parent) if str(p.parent) != "." else ""
            # Si una carpeta tiene package.json y otro manifiesto (pom.xml, go.mod...), manda el otro:
            # el package.json suele ser solo el tooling del frontend o del build.
            if carpeta not in manifiestos or manifiestos[carpeta] == "JavaScript":
                manifiestos[carpeta] = MANIFIESTOS[p.name]
    partes = []
    raiz_es_app = "" in manifiestos
    for carpeta, lenguaje in sorted(manifiestos.items()):
        if CARPETAS_PRUEBA.search(carpeta + "/"):
            tipo = "pruebas"
        elif lenguaje == "JavaScript" and (CARPETAS_FRONT.search(carpeta + "/") or not carpeta and not raiz_es_app):
            tipo = "frontend"
        elif carpeta == "" or carpeta.count("/") == 0 and lenguaje in ("Java", "Kotlin") and not raiz_es_app:
            tipo = "app"
        else:
            tipo = "herramientas" if raiz_es_app else "app"
        partes.append({"id": re.sub(r"[^a-z0-9]+", "-", (carpeta or "raiz").lower()).strip("-") or "raiz",
                       "carpeta": carpeta, "lenguaje": lenguaje, "tipo": tipo,
                       "nombre": _nombre_parte(carpeta, lenguaje, tipo), "produccion": tipo in ("app", "frontend")})
    if any(CARPETAS_INFRA.search(r) or r.endswith(EXT_INFRA) for r in rutas):
        partes.append({"id": "infra", "carpeta": "*infra*", "lenguaje": "Terraform, Kubernetes, CI", "tipo": "infra",
                       "nombre": "Infraestructura y CI", "produccion": True})
    if any(CARPETAS_PRUEBA.search(r) for r in rutas) and not any(p["tipo"] == "pruebas" for p in partes):
        partes.append({"id": "pruebas", "carpeta": "*pruebas*", "lenguaje": "", "tipo": "pruebas",
                       "nombre": "Pruebas", "produccion": False})
    return partes



def inventory(eid: str) -> dict:
    """Lee el ZIP validado de la evaluación en memoria, sin ejecutar el código."""
    with ZipFile(BytesIO(data.input_bytes(eid))) as source:
        files = [f for f in source.infolist() if not f.is_dir()]
        paths = [f.filename for f in files]
        endpoints = []
        destinations = []
        paths_set = {PurePosixPath(name) for name in paths}
        hygiene = []
        for path in sorted(paths_set):
            if "node_modules" in path.parts or "vendor" in path.parts:
                continue
            if path.name == "package.json":
                locks = ("package-lock.json","npm-shrinkwrap.json","pnpm-lock.yaml","yarn.lock","bun.lock","bun.lockb")
                present = [str(path.parent / lock) for lock in locks if path.parent / lock in paths_set]
                hygiene.append((str(path),"Lockfile en el mismo directorio",", ".join(present) or "Sin evidencia en ese directorio"))
            if path.name.lower() in ("security.md","codeowners") or path.name.lower().startswith("readme."):
                hygiene.append((str(path),"Documento presente","Encontrado"))
        cert_paths = [str(path) for path in sorted(paths_set) if path.suffix.lower() in
                      (".pem",".crt",".cer",".key",".p12",".pfx",".jks",".pub")]
        skipped = 0
        for f in files:
            path = PurePosixPath(f.filename)
            if any(p in ("node_modules",".git","vendor",".venv") for p in path.parts):
                continue
            spec = path.suffix.lower() in (".json",".yml",".yaml") and any(
                w in path.name.lower() for w in ("openapi","swagger"))
            if not spec and path.suffix.lower() not in _EXT_CODIGO | {".jsx",".tsx"}:
                continue
            if f.file_size > LIMITE_BYTES_ARCHIVO or len(endpoints) >= LIMITE_ENDPOINTS:
                skipped += 1
                continue
            text = source.read(f).decode("utf-8", errors="replace")
            if path.suffix.lower() in (".js",".mjs",".ts",".jsx",".tsx") and len(destinations) < LIMITE_ENDPOINTS:
                destinations.extend(flow_evidence.browser_destinations(text, f.filename)[:LIMITE_ENDPOINTS-len(destinations)])
            if path.suffix.lower() == ".py" and len(destinations) < LIMITE_ENDPOINTS:
                destinations.extend(flow_evidence.destinations(text, f.filename)[:LIMITE_ENDPOINTS-len(destinations)])
            if spec and path.suffix.lower() == ".json":
                try:
                    parsed = extraer_de_openapi_json(json.loads(text), f.filename)
                except (ValueError, RecursionError):
                    skipped += 1
                    continue
            elif spec:
                parsed = extraer_de_openapi_yaml(text, f.filename)
            else:
                parsed = extraer_de_codigo(text, f.filename)
            free = LIMITE_ENDPOINTS - len(endpoints)
            skipped += int(len(parsed) > free)
            endpoints.extend(parsed[:free])
    return {"parts": detectar_partes(paths), "endpoints": [asdict(ep) for ep in endpoints],
            "skipped": skipped, "hygiene": hygiene, "destinations": destinations, "crypto_files": cert_paths}
