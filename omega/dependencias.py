"""Plan de instalación de dependencias para la app a validar (etapa previa al DAST).

Solo decide QUÉ se instala y CÓMO, a partir de los archivos del repositorio. No ejecuta nada.
Reglas:
- Solo se instala desde un lockfile o desde versiones fijadas; sin eso, la etapa no corre.
- Nunca se ejecutan scripts de instalación (npm con --ignore-scripts; pip sin compilar código ajeno).
- Cada gestor declara los únicos hosts a los que puede salir.
"""
import re

# Hosts permitidos por gestor. Los consume el proxy de salida (Kubernetes no filtra por nombre de host).
HOSTS = {
    "npm": ["registry.npmjs.org"],
    "pip": ["pypi.org", "files.pythonhosted.org"],
    "maven": ["repo.maven.apache.org", "repo1.maven.org"],
    "nuget": ["api.nuget.org"],  # Motor dotnet (restore y avisos de NuGet), especificación v1 §7.
}

_PIN_PIP = re.compile(r"^\s*[A-Za-z0-9_.\-]+(\[[^\]]*\])?==[^\s;]+", re.MULTILINE)


def _nombres(archivos) -> set[str]:
    return {a.replace("\\", "/").rsplit("/", 1)[-1] for a in archivos}


def plan_dependencias(archivos, requirements_texto: str | None = None) -> dict:
    """{"gestor", "comando", "hosts"} o {"sin_plan": motivo}."""
    nombres = _nombres(archivos)
    if "package.json" in nombres:
        if "package-lock.json" not in nombres:
            return {"sin_plan": "npm sin package-lock.json: no se instala con versiones sin fijar"}
        return {"gestor": "npm", "hosts": HOSTS["npm"],
                "comando": ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"]}
    if "requirements.txt" in nombres:
        texto = requirements_texto or ""
        lineas = [l for l in texto.splitlines() if l.strip() and not l.lstrip().startswith("#")]
        if not lineas or any(not _PIN_PIP.match(l) for l in lineas):
            return {"sin_plan": "requirements.txt con dependencias sin versión fijada (==)"}
        return {"gestor": "pip", "hosts": HOSTS["pip"],
                "comando": ["pip", "install", "--no-deps", "--only-binary=:all:", "-r", "requirements.txt"]}
    if "pom.xml" in nombres:
        return {"gestor": "maven", "hosts": HOSTS["maven"],
                "comando": ["mvn", "-B", "dependency:go-offline"]}
    return {"sin_plan": "no se reconoce un gestor de dependencias con versiones fijadas"}
