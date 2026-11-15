from __future__ import annotations

import os
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

DIRS_IGNORADOS = frozenset({
    ".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build",
    "target", ".idea", ".gradle", "bower_components", ".terraform",
})
EXT_LENGUAJE = {
    ".java": "java", ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript", ".go": "golang", ".php": "php",
    ".rb": "ruby", ".cs": "csharp",
}
LOCKS_NODE = frozenset({"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb"})
EXT_CABECERA = (".yaml", ".yml", ".json")
LIMITE_ARCHIVOS = 300_000
LIMITE_CABECERAS = 3000
BYTES_CABECERA = 4096

_OPENAPI = re.compile(r"""^\s*["']?(openapi|swagger)["']?\s*:""", re.MULTILINE)
_K8S_API = re.compile(r"^apiVersion\s*:", re.MULTILINE)
_K8S_KIND = re.compile(r"^kind\s*:", re.MULTILINE)


@dataclass(frozen=True)
class Deteccion:
    lenguajes: tuple[str, ...]
    tecnologias: tuple[str, ...]
    openapi: tuple[str, ...]
    node_sin_lock: tuple[str, ...]
    movil: bool
    archivos: int
    truncado: bool


def listar_archivos(raiz: Path, limite: int = LIMITE_ARCHIVOS) -> tuple[list[str], bool]:
    rutas: list[str] = []
    for actual, carpetas, archivos in os.walk(raiz):
        carpetas[:] = sorted(c for c in carpetas if c not in DIRS_IGNORADOS)
        base = PurePosixPath(Path(actual).relative_to(raiz).as_posix())
        for nombre in sorted(archivos):
            rutas.append(str(base / nombre) if str(base) != "." else nombre)
            if len(rutas) >= limite:
                return rutas, True
    return rutas, False


def candidatos_cabecera(rutas: list[str]) -> list[str]:
    return [r for r in rutas if r.lower().endswith(EXT_CABECERA)][:LIMITE_CABECERAS]


def leer_cabeceras(raiz: Path, rutas: list[str]) -> dict[str, str]:
    cabeceras: dict[str, str] = {}
    for relativa in rutas:
        ruta = raiz / relativa
        if ruta.is_symlink() or not ruta.is_file():
            continue
        with ruta.open("rb") as archivo:
            cabeceras[relativa] = archivo.read(BYTES_CABECERA).decode("utf-8", errors="replace")
    return cabeceras


def _es_ci(ruta: PurePosixPath) -> bool:
    texto = ruta.as_posix()
    return (
        texto.startswith(".github/workflows/")
        or ruta.name in (".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml")
        or texto.startswith(".circleci/")
    )


def _tecnologias_por_nombre(ruta: PurePosixPath) -> set[str]:
    nombre = ruta.name
    encontradas: set[str] = set()
    if nombre == "Dockerfile" or nombre.startswith("Dockerfile.") or nombre.endswith(".dockerfile"):
        encontradas.add("docker")
    if nombre.startswith(("docker-compose", "compose.")) and nombre.endswith((".yml", ".yaml")):
        encontradas.add("compose")
    if nombre.endswith(".tf"):
        encontradas.add("terraform")
    if nombre == "Chart.yaml":
        encontradas.add("helm")
    if nombre == "AndroidManifest.xml":
        encontradas.add("android")
    if nombre == "Info.plist" or ruta.suffix == ".swift" or any(p.endswith(".xcodeproj") for p in ruta.parts):
        encontradas.add("ios")
    if _es_ci(ruta):
        encontradas.add("ci")
    return encontradas


def detectar(rutas: list[str], cabeceras: dict[str, str], truncado: bool = False) -> Deteccion:
    conteo: Counter[str] = Counter()
    tecnologias: set[str] = set()
    openapi: list[str] = []
    dirs_package: set[str] = set()
    dirs_lock: set[str] = set()

    for texto in rutas:
        ruta = PurePosixPath(texto)
        lenguaje = EXT_LENGUAJE.get(ruta.suffix.lower())
        if lenguaje:
            conteo[lenguaje] += 1
        tecnologias |= _tecnologias_por_nombre(ruta)
        carpeta = str(ruta.parent)
        if ruta.name == "package.json":
            dirs_package.add(carpeta)
        elif ruta.name in LOCKS_NODE:
            dirs_lock.add(carpeta)

    for relativa, cabecera in cabeceras.items():
        if _OPENAPI.search(cabecera):
            openapi.append(relativa)
        elif _K8S_API.search(cabecera) and _K8S_KIND.search(cabecera):
            tecnologias.add("kubernetes")
    if openapi:
        tecnologias.add("openapi")

    return Deteccion(
        lenguajes=tuple(l for l, _ in conteo.most_common()),
        tecnologias=tuple(sorted(tecnologias)),
        openapi=tuple(sorted(openapi)),
        node_sin_lock=tuple(sorted(dirs_package - dirs_lock)),
        movil=bool({"android", "ios"} & tecnologias),
        archivos=len(rutas),
        truncado=truncado,
    )


def detectar_repo(raiz: Path) -> tuple[Deteccion, list[str]]:
    rutas, truncado = listar_archivos(raiz)
    cabeceras = leer_cabeceras(raiz, candidatos_cabecera(rutas))
    return detectar(rutas, cabeceras, truncado), rutas


def deteccion_a_dict(det: Deteccion) -> dict:
    return {k: list(v) if isinstance(v, tuple) else v for k, v in asdict(det).items()}


def deteccion_desde_dict(datos: dict) -> Deteccion:
    return Deteccion(
        lenguajes=tuple(datos.get("lenguajes", ())),
        tecnologias=tuple(datos.get("tecnologias", ())),
        openapi=tuple(datos.get("openapi", ())),
        node_sin_lock=tuple(datos.get("node_sin_lock", ())),
        movil=bool(datos.get("movil", False)),
        archivos=int(datos.get("archivos", 0)),
        truncado=bool(datos.get("truncado", False)),
    )
