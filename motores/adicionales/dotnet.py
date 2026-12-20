"""Motor dotnet (csharp, especificación v1 §7): `dotnet list package --vulnerable` sobre los proyectos .NET.

Dos etapas, como DAST:
- deps (red solo a api.nuget.org): copia los archivos de proyecto, restaura y consulta los avisos de NuGet.
  Guarda la salida cruda en /deps/dotnet-raw.json.
- scan (sin red): normaliza esa salida a hallazgos en /salida/dotnet.json.
Sin proyectos .NET el artefacto queda con «skipped» y la evaluación sigue.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

MAX_PROYECTOS = 30
IGNORAR = {".git", "node_modules", "bin", "obj"}
# Archivos que la restauración necesita; el código fuente no se copia. nuget.config del repo tampoco:
# las fuentes son solo las de NUGET_CONFIG.
ARCHIVOS = {"directory.build.props", "directory.build.targets", "directory.packages.props", "global.json",
            "packages.lock.json"}
NUGET_CONFIG = """<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources><clear /><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources>
</configuration>
"""
SEVERIDAD = {"critical": "critica", "high": "alta", "moderate": "media", "low": "baja"}
SIN_PROYECTOS = "sin proyectos .NET"


def proyectos(repo: Path) -> list[Path]:
    encontrados = []
    for raiz, dirs, archivos in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in IGNORAR)
        for nombre in sorted(archivos):
            if nombre.lower().endswith((".csproj", ".fsproj", ".vbproj")) and not (Path(raiz) / nombre).is_symlink():
                encontrados.append(Path(raiz) / nombre)
    return encontrados[:MAX_PROYECTOS]


def copiar_proyectos(repo: Path, destino: Path) -> list[Path]:
    """Copia proyectos y archivos de restauración conservando las rutas relativas."""
    copiados = []
    for raiz, dirs, archivos in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in IGNORAR)
        for nombre in archivos:
            origen = Path(raiz) / nombre
            if origen.is_symlink():
                continue
            if nombre.lower() in ARCHIVOS or nombre.lower().endswith((".csproj", ".fsproj", ".vbproj")):
                final = destino / origen.relative_to(repo)
                final.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(origen, final)
    for p in proyectos(repo):
        copiados.append(destino / p.relative_to(repo))
    return copiados


def deps(dotnet: Path, repo: Path, deps_dir: Path) -> None:
    fuente = deps_dir / "src"
    shutil.rmtree(fuente, ignore_errors=True)
    copiados = copiar_proyectos(repo, fuente)
    (fuente / "nuget.config").write_text(NUGET_CONFIG)
    env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1", DOTNET_SKIP_FIRST_TIME_EXPERIENCE="1",
               DOTNET_SYSTEM_GLOBALIZATION_INVARIANT="1", NUGET_PACKAGES=str(deps_dir / "nuget"), HOME="/tmp")
    resultado = {"projects": [], "errors": []}
    for proyecto in copiados:
        relativo = str(proyecto.relative_to(fuente))
        r = subprocess.run([str(dotnet), "restore", str(proyecto), "--configfile", str(fuente / "nuget.config")],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600, check=False)
        if r.returncode != 0:
            resultado["errors"].append(relativo + ": no se pudo restaurar")
            continue
        r = subprocess.run([str(dotnet), "list", str(proyecto), "package", "--vulnerable", "--include-transitive",
                            "--format", "json", "--output-version", "1", "--config", str(fuente / "nuget.config")],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600, check=False)
        try:
            salida = json.loads(r.stdout)
        except ValueError:
            resultado["errors"].append(relativo + ": dotnet list package no devolvió JSON")
            continue
        for p in salida.get("projects") or []:
            resultado["projects"].append({**p, "path": relativo})
    (deps_dir / "dotnet-raw.json").write_text(json.dumps(resultado))


def normalizar(crudo: dict) -> list[dict]:
    hallazgos = []
    for proyecto in crudo.get("projects") or []:
        for marco in proyecto.get("frameworks") or []:
            for paquete in (marco.get("topLevelPackages") or []) + (marco.get("transitivePackages") or []):
                for aviso in paquete.get("vulnerabilities") or []:
                    url = str(aviso.get("advisoryurl") or "")
                    regla = url.rstrip("/").rsplit("/", 1)[-1] if url.startswith("https://") else "nuget-aviso"
                    hallazgos.append(dict(
                        rule=regla[:120], message=f"{paquete.get('id')} {paquete.get('resolvedVersion')} con aviso {regla}"[:500],
                        severity=SEVERIDAD.get(str(aviso.get("severity") or "").lower(), "media"),
                        path=str(proyecto.get("path") or "")[:300], line=0, package=str(paquete.get("id") or "")[:200],
                        installed=str(paquete.get("resolvedVersion") or "")[:100], fixed=None,
                        cve=regla if regla.startswith(("CVE-", "GHSA-")) else None))
    return hallazgos


def scan(repo: Path, deps_dir: Path) -> dict:
    artefacto = {"engine": "dotnet", "schema": 1, "findings": []}
    if not proyectos(repo):
        return {**artefacto, "skipped": SIN_PROYECTOS}
    crudo_path = deps_dir / "dotnet-raw.json"
    if not crudo_path.is_file():
        raise RuntimeError("Falta la salida de la etapa de dependencias de dotnet")
    crudo = json.loads(crudo_path.read_bytes())
    if crudo.get("errors"):
        raise RuntimeError("dotnet sin evidencia completa: " + "; ".join(crudo["errors"])[:500])
    return {**artefacto, "findings": normalizar(crudo)}
