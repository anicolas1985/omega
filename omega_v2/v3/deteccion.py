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
    ".rs": "rust", ".kt": "kotlin", ".kts": "kotlin", ".swift": "swift", ".dart": "dart",
    ".cpp": "cpp", ".c": "c", ".cob": "cobol", ".cbl": "cobol", ".scala": "scala",
    ".rb": "ruby", ".cs": "csharp",
}
LOCKS_NODE = frozenset({"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb"})
EXT_CABECERA = (".yaml", ".yml", ".json")
LIMITE_ARCHIVOS = 300_000
LIMITE_CABECERAS = 3000
BYTES_CABECERA = 4096

_OPENAPI = re.compile(r"""^\s*["']?(openapi|swagger)["']?\s*:""", re.MULTILINE)
_CFN = re.compile(r"AWSTemplateFormatVersion|^\s*[\"']?Resources[\"']?\s*:\s*$", re.MULTILINE)
_ARM = re.compile(r"schema\.management\.azure\.com/.*deploymentTemplate")
_K8S_API = re.compile(r"^apiVersion\s*:", re.MULTILINE)
_K8S_KIND = re.compile(r"^kind\s*:", re.MULTILINE)


# Marcos de Checkov y cómo se reconoce cada uno por el nombre del archivo. Lo que se reconoce por el
# contenido (kubernetes, cloudformation, arm, openapi) se resuelve aparte, con las cabeceras.
MARCO_POR_NOMBRE = (
    ("terraform", lambda r: r.suffix in (".tf", ".tfvars")),
    ("bicep", lambda r: r.suffix == ".bicep"),
    ("helm", lambda r: r.name == "Chart.yaml"),
    ("dockerfile", lambda r: r.name == "Dockerfile" or r.name.startswith("Dockerfile.") or r.suffix == ".dockerfile"),
    ("github_actions", lambda r: ".github" in r.parts and "workflows" in r.parts and r.suffix in (".yml", ".yaml")),
    ("gitlab_ci", lambda r: r.name == ".gitlab-ci.yml"),
    ("bitbucket_pipelines", lambda r: r.name == "bitbucket-pipelines.yml"),
    ("circleci_pipelines", lambda r: ".circleci" in r.parts and r.name.startswith("config.")),
    ("azure_pipelines", lambda r: r.name.startswith("azure-pipelines") and r.suffix in (".yml", ".yaml")),
    ("serverless", lambda r: r.name.startswith("serverless.") and r.suffix in (".yml", ".yaml")),
    ("ansible", lambda r: r.name in ("ansible.cfg", "playbook.yml", "site.yml") or "roles" in r.parts and r.name == "main.yml"),
)
# Qué revisa cada marco, para explicarlo en la web.
QUE_REVISA = {
    "terraform": "Terraform (.tf)", "bicep": "Bicep (.bicep)", "helm": "Charts de Helm",
    "dockerfile": "Dockerfile", "github_actions": "Workflows de GitHub Actions", "gitlab_ci": "Pipelines de GitLab CI",
    "bitbucket_pipelines": "Pipelines de Bitbucket", "circleci_pipelines": "Pipelines de CircleCI",
    "azure_pipelines": "Pipelines de Azure DevOps", "serverless": "Serverless Framework", "ansible": "Playbooks de Ansible",
    "kubernetes": "Manifiestos de Kubernetes", "cloudformation": "Plantillas de CloudFormation",
    "arm": "Plantillas ARM de Azure", "openapi": "Especificaciones OpenAPI", "secrets": "Secretos en cualquier archivo",
}


@dataclass(frozen=True)
class Deteccion:
    lenguajes: tuple[str, ...]
    tecnologias: tuple[str, ...]
    openapi: tuple[str, ...]
    node_sin_lock: tuple[str, ...]
    movil: bool
    archivos: int
    truncado: bool
    marcos_iac: tuple[str, ...] = ()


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

    marcos: set[str] = set()

    for texto in rutas:
        ruta = PurePosixPath(texto)
        marcos |= {m for m, aplica in MARCO_POR_NOMBRE if aplica(ruta)}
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
        elif _ARM.search(cabecera):
            marcos.add("arm")
        elif _CFN.search(cabecera):
            marcos.add("cloudformation")
        elif _K8S_API.search(cabecera) and _K8S_KIND.search(cabecera):
            tecnologias.add("kubernetes")
            marcos.add("kubernetes")
    if openapi:
        tecnologias.add("openapi")
        marcos.add("openapi")

    return Deteccion(
        lenguajes=tuple(l for l, _ in conteo.most_common()),
        tecnologias=tuple(sorted(tecnologias)),
        openapi=tuple(sorted(openapi)),
        node_sin_lock=tuple(sorted(dirs_package - dirs_lock)),
        movil=bool({"android", "ios"} & tecnologias),
        archivos=len(rutas),
        truncado=truncado,
        marcos_iac=tuple(sorted(marcos)),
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
        marcos_iac=tuple(datos.get("marcos_iac", ())),
    )


# Valores que OMEGA reconoce. La interfaz los ofrece en una lista y el backend solo acepta estos.
OPCIONES = {
    "lenguajes": tuple(sorted(set(EXT_LENGUAJE.values()))),
    "tecnologias": ("android", "ci", "compose", "docker", "helm", "ios", "kubernetes", "openapi", "terraform"),
    "marcos_iac": ("ansible", "arm", "azure_pipelines", "bicep", "bitbucket_pipelines", "circleci_pipelines",
                   "cloudformation", "dockerfile", "github_actions", "gitlab_ci", "helm", "kubernetes",
                   "openapi", "serverless", "terraform"),
}
