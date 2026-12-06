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
    return None


def arranque_sugerido(stack: str | None) -> list[str] | None:
    return list(ARRANQUE[stack]) if stack in ARRANQUE else None


def _metodos_flask(opciones: str) -> list[str]:
    m = re.search(r"methods\s*=\s*\[([^\]]*)\]", opciones)
    if not m:
        return ["GET"]
    return [x.upper() for x in re.findall(r"['\"]([A-Za-z]+)['\"]", m.group(1))] or ["GET"]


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
    return rutas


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
        contratos[archivo] = {"metodo": r["metodo"], "formulario": r["formulario"]}
    return rutas, contratos
