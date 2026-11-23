"""Buenas prácticas del repo: los controles de OpenSSF Scorecard (modo local) y una lista de higiene propia.

La higiene se arma durante el escaneo, mientras el código está, y queda en extra/higiene.json. La web junta las
dos cosas con resumir(): nombre en castellano, qué significa, si se cumple, dónde está el problema y cómo arreglarlo.
"""
from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from ..deteccion import Deteccion
from .estructura import CARPETAS_PRUEBA, _leer

# Scorecard: (nombre, qué revisa, cómo arreglarlo, informativo). Informativo: no es un problema de seguridad en un
# repo interno (licencia, publicación de versiones), así que no cuenta en el "cumple X de Y".
SCORECARD = {
    "Dangerous-Workflow": ("Workflows sin patrones peligrosos",
                           "Un workflow que usa datos de un pull request sin filtrar (título, rama, cuerpo) permite que "
                           "cualquiera que abra un PR ejecute comandos en el CI, con sus permisos y secretos.",
                           "Pasar esos datos a run por variables de entorno (env:) en vez de ${{ }} dentro del script, y no "
                           "usar pull_request_target con checkout del código del PR.", False),
    "Token-Permissions": ("Permisos mínimos de los tokens del CI",
                          "Si el token del workflow tiene permisos de escritura de más, un paso comprometido puede "
                          "modificar el repo, publicar versiones o leer secretos.",
                          "Declarar permissions: contents: read arriba del workflow y dar escritura solo al job que la "
                          "necesita.", False),
    "Pinned-Dependencies": ("Dependencias del build fijadas por hash",
                            "Acciones de GitHub, imágenes de Docker y descargas de los scripts fijadas por hash: si "
                            "alguien altera una versión ya publicada, el build no la toma.",
                            "Fijar las acciones por commit (uses: dueño/acción@<sha> # v4) y las imágenes por digest "
                            "(FROM imagen@sha256:...). Dependabot y Renovate mantienen esos hashes al día.", False),
    "Binary-Artifacts": ("Sin binarios en el repo",
                         "Un ejecutable guardado en el repo no se puede revisar como código: puede esconder cualquier cosa.",
                         "Sacarlo del repo y generarlo en el build, o bajarlo de su origen verificando su hash.", False),
    "Dependency-Update-Tool": ("Actualización automática de dependencias",
                               "Dependabot o Renovate avisan y proponen el cambio cuando sale una corrección de seguridad.",
                               "Agregar .github/dependabot.yml (GitHub) o renovate.json (GitHub o GitLab).", False),
    "SAST": ("Análisis estático en el CI",
             "Que el CI revise el código en cada cambio (CodeQL, Semgrep u otro), no solo cuando lo escanea Omega.",
             "Sumar un paso de SAST al pipeline del repo.", False),
    "Security-Policy": ("Política de seguridad",
                        "Un SECURITY.md dice a quién y cómo reportar una vulnerabilidad.",
                        "Agregar SECURITY.md con el contacto del equipo de seguridad.", False),
    "License": ("Licencia", "Archivo de licencia en el repo. En un repo interno es informativo.",
                "Agregar LICENSE si el código se comparte afuera.", True),
    "Packaging": ("Publicación de versiones por el CI", "Que las versiones se publiquen desde el CI y no a mano. Informativo.",
                  "Publicar las versiones con un workflow.", True),
}
# Lo que Scorecard revisa con la API del proveedor y no se puede ver mirando el código.
NO_LOCALES = ("protección de ramas", "revisión de código antes de mezclar", "versiones firmadas", "pruebas en los PR",
              "actividad del repo", "fuzzing")
_UBICACION = re.compile(r":\s*(\S+?):(\d+)\s*$")


def _estado(puntaje: int) -> str:
    return "na" if puntaje < 0 else "ok" if puntaje >= 10 else "mal" if puntaje == 0 else "aviso"


def _detalle(linea: str) -> dict:
    texto = re.sub(r"^(Warn|Info|Debug):\s*", "", linea).strip()
    ubicacion = _UBICACION.search(texto)
    archivo, numero = (ubicacion.group(1), int(ubicacion.group(2))) if ubicacion else ("", 0)
    if ubicacion:
        texto = texto[:ubicacion.start()].rstrip(" :")
    return {"texto": texto, "archivo": archivo, "linea": numero}


def controles_scorecard(datos: object) -> list[dict]:
    salida = []
    for control in (datos.get("checks") or []) if isinstance(datos, dict) else []:
        if not isinstance(control, dict) or control.get("name") not in SCORECARD:
            continue
        nombre, que, arreglo, informativo = SCORECARD[control["name"]]
        puntaje = int(control.get("score", -1))
        problemas = [_detalle(l) for l in control.get("details") or [] if isinstance(l, str) and l.startswith("Warn:")]
        salida.append({"id": control["name"], "control": nombre, "que": que, "arreglo": arreglo, "informativo": informativo,
                       "estado": _estado(puntaje), "puntaje": puntaje, "motivo": str(control.get("reason", "")),
                       "problemas": problemas[:40], "mas": max(0, len(problemas) - 40)})
    orden = {"mal": 0, "aviso": 1, "ok": 2, "na": 3}
    return sorted(salida, key=lambda c: (c["informativo"], orden[c["estado"]], c["control"]))


# ------------------------------------------------------------------------------------------------- higiene

_SIN_FIJAR = re.compile(r"^\s*(?![#-])([A-Za-z0-9_.\[\]-]+)\s*(?:$|[<>~!]=?|;)")
_MAVEN_FLOTANTE = re.compile(r"<version>\s*(LATEST|RELEASE|[\[(][^<]*,[^<]*[\])]|[^<]*-SNAPSHOT)\s*</version>")
MANIFIESTOS = {"package.json", "pom.xml", "build.gradle", "build.gradle.kts", "pipfile", "pyproject.toml", "go.mod",
               "gemfile", "composer.json", "cargo.toml", "packages.config", "pubspec.yaml"}
LOCKS = (  # (manifiesto, lockfiles que lo fijan, qué)
    ("Pipfile", ("Pipfile.lock",), "Pipfile sin Pipfile.lock"),
    ("go.mod", ("go.sum",), "go.mod sin go.sum"),
    ("Gemfile", ("Gemfile.lock",), "Gemfile sin Gemfile.lock"),
    ("composer.json", ("composer.lock",), "composer.json sin composer.lock"),
)


def _control(id_: str, control: str, que: str, estado: str, detalle: str = "", evidencia: list[str] | None = None,
             arreglo: str = "") -> dict:
    return {"id": id_, "control": control, "que": que, "estado": estado, "detalle": detalle,
            "evidencia": (evidencia or [])[:20], "mas": max(0, len(evidencia or []) - 20), "arreglo": arreglo}


def higiene(raiz: Path, rutas: list[str], det: Deteccion) -> list[dict]:
    """Lista de higiene del repo. Solo lectura de archivos chicos; nada se ejecuta."""
    produccion = [r for r in rutas if not CARPETAS_PRUEBA.search(r) and "node_modules/" not in r]
    nombres = {PurePosixPath(r).name.lower() for r in rutas}
    por_carpeta: dict[str, set[str]] = {}
    for r in produccion:
        p = PurePosixPath(r)
        por_carpeta.setdefault(str(p.parent), set()).add(p.name)

    sin_lock = [f"{c or '.'}/package.json sin package-lock.json" for c in det.node_sin_lock]
    for carpeta, archivos in por_carpeta.items():
        for manifiesto, locks, texto in LOCKS:
            if manifiesto in archivos and not set(locks) & archivos:
                # Un módulo de Go sin require no tiene dependencias: Go no genera go.sum y está bien.
                if manifiesto == "go.mod" and "require" not in (_leer(raiz, "go.mod" if carpeta == "." else f"{carpeta}/go.mod") or ""):
                    continue
                sin_lock.append(f"{carpeta}/{texto}" if carpeta != "." else texto)
    flotantes = []
    for r in produccion:
        nombre = PurePosixPath(r).name
        if re.fullmatch(r"requirements[\w.-]*\.txt", nombre):
            texto = _leer(raiz, r) or ""
            libres = [m.group(1) for linea in texto.splitlines() if (m := _SIN_FIJAR.match(linea))]
            if libres:
                flotantes.append(f"{r}: {', '.join(libres[:6])}{'…' if len(libres) > 6 else ''} sin versión exacta (==)")
        elif nombre == "pom.xml":
            # Solo dependencias: que el propio proyecto esté en x.y.z-SNAPSHOT es lo normal mientras se desarrolla.
            for bloque in re.finditer(r"<dependency>(.*?)</dependency>", _leer(raiz, r) or "", re.S):
                m = _MAVEN_FLOTANTE.search(bloque.group(1))
                if m:
                    artefacto = re.search(r"<artifactId>\s*([^<]+?)\s*</artifactId>", bloque.group(1))
                    flotantes.append(f"{r}: {artefacto.group(1) if artefacto else 'dependencia'} {m.group(1).strip()}")
    hay_dependencias = bool(det.lenguajes or sin_lock or flotantes
                            or {n for n in nombres if n in MANIFIESTOS or re.fullmatch(r"requirements[\w.-]*\.txt", n)})

    controles = [
        _control("lockfiles", "Lockfiles en todos los proyectos",
                 "El lockfile fija la versión exacta de cada dependencia, incluidas las indirectas. Sin él, cada build "
                 "puede traer versiones distintas, y el SCA ve menos de lo que se instala de verdad.",
                 "na" if not hay_dependencias else "mal" if sin_lock else "ok",
                 f"{len(sin_lock)} proyecto(s) sin lockfile" if sin_lock else "", sin_lock,
                 "Generar el lockfile (npm install, pipenv lock, go mod tidy, bundle lock, composer update) y subirlo al repo."),
        _control("versiones", "Versiones fijas en los manifiestos",
                 "Dependencias sin versión exacta (requirements sin ==, versiones LATEST, rangos o SNAPSHOT en Maven) "
                 "cambian solas de un build a otro.",
                 "na" if not hay_dependencias else "aviso" if flotantes else "ok",
                 f"{len(flotantes)} caso(s)" if flotantes else "", flotantes,
                 "Fijar la versión exacta (paquete==1.2.3, <version>1.2.3</version>) o usar un lockfile."),
        _control("env", "Sin archivos .env en el repo",
                 "Los .env suelen tener contraseñas y claves del entorno: no deberían subirse.",
                 "mal" if (envs := [r for r in rutas if re.fullmatch(r"\.env(\.[\w-]+)?", PurePosixPath(r).name)
                                    and not re.search(r"example|sample|template|dist|defaults?$", r, re.I)]) else "ok",
                 f"{len(envs)} archivo(s)" if envs else "", envs,
                 "Sacarlos del repo (y del historial), rotar lo que tengan y dejar un .env.example sin valores."),
        _control("gitignore", "Archivo .gitignore", "Evita subir por error archivos locales, compilados o con secretos.",
                 "ok" if ".gitignore" in nombres else "aviso", "", [],
                 "Agregar un .gitignore para el lenguaje del repo."),
        _control("codeowners", "Responsables del código (CODEOWNERS)",
                 "Define quién tiene que aprobar los cambios de cada parte. En GitHub y GitLab se puede exigir esa aprobación.",
                 "ok" if any(PurePosixPath(r).name == "CODEOWNERS" for r in rutas) else "aviso", "", [],
                 "Agregar .github/CODEOWNERS (o .gitlab/CODEOWNERS) y exigir la revisión de los responsables."),
        _control("readme", "README", "Documenta qué hace el repo y cómo se usa.",
                 "ok" if any(n.startswith("readme") for n in nombres) else "aviso", "", [], "Agregar un README."),
    ]
    return controles


def resumir(scorecard: object, higiene_: object) -> dict:
    controles = controles_scorecard(scorecard)
    propios = higiene_ if isinstance(higiene_, list) else []
    evaluados = [c for c in controles if not c["informativo"] and c["estado"] != "na"] + [c for c in propios if c["estado"] != "na"]
    return {
        "scorecard": controles, "higiene": propios, "hay_scorecard": isinstance(scorecard, dict),
        "cumple": sum(1 for c in evaluados if c["estado"] == "ok"), "evaluados": len(evaluados),
        "problemas": sum(1 for c in evaluados if c["estado"] == "mal"), "no_locales": NO_LOCALES,
    }

