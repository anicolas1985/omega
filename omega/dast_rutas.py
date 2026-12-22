"""Detección de stack e inferencia de rutas HTTP para el plan DAST.

Solo lee el código fuente del repositorio (texto). No ejecuta nada ni instala dependencias.
Criterio conservador: una ruta se asocia a un archivo solo si ese archivo define exactamente una ruta.
Si hay varias, el hallazgo queda sin ruta y `dast_plan` lo reporta como «no probado».
"""
import re

# Archivos que identifican el stack. El orden importa: el primero que aparece decide.
MARCAS_STACK = [
    ("node", ("package.json",)),
    ("java", ("pom.xml", "build.gradle", "build.gradle.kts")),
    ("python", ("requirements.txt", "pyproject.toml", "app.py", "manage.py")),
]

# Comando de arranque sugerido por stack. El operador puede sobreescribirlo en la evaluación (commands).
ARRANQUE = {
    "node": ["npm", "start"],
    "java": ["mvn", "-q", "spring-boot:run"],
    "python": ["python3", "app.py"],
}

PATRON_EXPRESS = re.compile(r"\b(?:app|router)\.(get|post|put|delete|patch)\(\s*['\"`]([^'\"`]+)['\"`]")
PATRON_FLASK = re.compile(r"@(?:app|bp|blueprint)\.route\(\s*['\"]([^'\"]+)['\"]([^)]*)\)")
PATRON_SPRING = re.compile(r"@(Get|Post|Put|Delete|Patch)Mapping\(\s*(?:(?:value|path)\s*=\s*)?\"([^\"]+)\"")


def detectar_stack(archivos) -> str | None:
    """Stack de la aplicación según los nombres de archivo del repositorio (rutas relativas)."""
    nombres = {a.replace("\\", "/").rsplit("/", 1)[-1] for a in archivos}
    for stack, marcas in MARCAS_STACK:
        if any(m in nombres for m in marcas):
            return stack
    if any(n.endswith(".csproj") for n in nombres):
        return "dotnet"
    return None


def arranque_sugerido(stack: str | None) -> list[str] | None:
    return list(ARRANQUE[stack]) if stack in ARRANQUE else None


def _metodos_flask(opciones: str) -> list[str]:
    m = re.search(r"methods\s*=\s*\[([^\]]*)\]", opciones)
    if not m:
        return ["GET"]
    return [x.upper() for x in re.findall(r"['\"]([A-Za-z]+)['\"]", m.group(1))] or ["GET"]


# Solo rutas literales de una única acción MVC. Las plantillas dinámicas quedan sin plan.
HTTP_MVC = re.compile(r'\[Http(Get|Post)(?:\(\s*"([^"]*)"\s*\))?\s*\]')
CLASE_MVC = re.compile(r'\[Route\(\s*"([^"]*)"\s*\)\]\s*(?:\[[^\]]+\]\s*)*'
                       r'public\s+(?:(?:partial|sealed)\s+)*class\s+(\w+Controller)\b')
ACCION_MVC = re.compile(r'\s*(?:\[[^\]]+\]\s*)*public\s+(?:async\s+)?[\w.<>,?\[\]\s]+?\s+'
                        r'\w+\s*\(((?:\[[^\]]*\]|[^()])*)\)\s*\{')
PARAM_MVC = re.compile(r'\[From(Query|Form)(?:\(\s*Name\s*=\s*"([^"]+)"\s*\))?\]'
                       r'\s*(?:string|int|long|Guid)\s+(\w+)\b')
TOKENS_CSHARP = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|@"(?:[^"]|"")*"|"(?:\\.|[^"\\])*"|'
                           r"'(?:\\.|[^'\\])*'|[{}]")


def rutas_mvc(texto: str) -> list[dict]:
    acciones = list(HTTP_MVC.finditer(texto))
    clases = list(CLASE_MVC.finditer(texto))
    if len(acciones) != 1 or len(clases) > 1:
        return []
    accion = acciones[0]
    if len(re.findall(r"\[Route\s*\(", texto)) != len(clases):
        return []  # Una ruta adicional podría cambiar el prefijo de la acción.
    prefijo, controlador = clases[0].groups() if clases and clases[0].end() < accion.start() else ("", "")
    metodo, plantilla = accion.groups()
    plantilla = plantilla or ""
    if plantilla.startswith("/"):
        ruta = plantilla
    else:
        ruta = "/".join(x.strip("/") for x in (prefijo, plantilla) if x)
    ruta = ruta.replace("[controller]", controlador.removesuffix("Controller"))
    if not ruta or any(c in ruta for c in "{}[]?#~\\") or ruta.startswith("//") or "://" in ruta:
        return []
    firma = ACCION_MVC.match(texto, accion.end())
    if not firma:
        return []
    profundidad, fin = 1, None
    for token in TOKENS_CSHARP.finditer(texto, firma.end()):
        if token.group() == "{":
            profundidad += 1
        elif token.group() == "}":
            profundidad -= 1
            if not profundidad:
                fin = token.end()
                break
    if fin is None:
        return []
    parametros = [(variable, nombre or variable, "query" if origen == "Query" else "cuerpo")
                  for origen, nombre, variable in PARAM_MVC.findall(firma.group(1))]
    return [{"metodo": metodo.upper(), "ruta": "/" + ruta.lstrip("/"), "formulario": metodo == "Post",
             "parametros": parametros, "inicio": texto.count("\n", 0, firma.start()) + 1,
             "fin": texto.count("\n", 0, fin) + 1}]


def rutas_de_archivo(texto: str) -> list[dict]:
    """Rutas HTTP definidas en un archivo: [{"metodo", "ruta", "formulario"}]."""
    rutas: list[dict] = []
    for metodo, ruta in PATRON_EXPRESS.findall(texto):
        # Express con express.urlencoded acepta formularios; con solo express.json no.
        formulario = "urlencoded" in texto
        rutas.append({"metodo": metodo.upper(), "ruta": ruta, "formulario": formulario and metodo.lower() == "post"})
    for ruta, opciones in PATRON_FLASK.findall(texto):
        for metodo in _metodos_flask(opciones):
            rutas.append({"metodo": metodo, "ruta": ruta, "formulario": metodo == "POST"})
    for metodo, ruta in PATRON_SPRING.findall(texto):
        rutas.append({"metodo": metodo.upper(), "ruta": ruta, "formulario": metodo.lower() == "post"})
    return rutas + rutas_mvc(texto)


def mapa_de_rutas(fuentes: dict[str, str]) -> tuple[dict[str, str], dict[str, dict]]:
    """Desde {archivo: texto} arma (rutas, contratos) para `dast_plan.construir`.

    Solo se mapea un archivo que define exactamente una ruta; el resto queda sin mapear a propósito.
    """
    rutas, contratos = {}, {}
    for archivo, texto in fuentes.items():
        definidas = rutas_de_archivo(texto)
        if len(definidas) != 1:
            continue
        r = definidas[0]
        rutas[archivo] = r["ruta"]
        contratos[archivo] = {k: v for k, v in r.items() if k != "ruta"}
    return rutas, contratos
