"""Motores openapi de la especificación v1 (§7): spectral sin red sobre las especificaciones del repositorio.

Sin especificación OpenAPI el motor no falla: deja el artefacto con «skipped» y la evaluación sigue.
"""
import json
import os
import re
import subprocess
from pathlib import Path

MAX_SPECS = 20
MAX_BYTES = 5 * 1024 * 1024
IGNORAR = {".git", "node_modules", "vendor", "bin", "obj", "dist"}
# Clave de primer nivel con una versión: «openapi: 3.x» (YAML) o {"swagger": "2.0"} (JSON).
CLAVE = re.compile(rb"""(^|[{,])\s*["']?(openapi|swagger)["']?\s*:\s*["']?[23]\.""", re.MULTILINE)
SEVERIDAD = {0: "alta", 1: "media", 2: "baja", 3: "info"}
SIN_SPEC = "sin especificación OpenAPI"


def especificaciones(repo: Path) -> list[Path]:
    """Archivos JSON o YAML cuya cabecera declara openapi: o swagger:, en orden estable."""
    encontradas = []
    for raiz, dirs, archivos in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in IGNORAR)
        for nombre in sorted(archivos):
            ruta = Path(raiz) / nombre
            if ruta.suffix.lower() not in {".json", ".yaml", ".yml"} or ruta.is_symlink():
                continue
            try:
                if ruta.stat().st_size > MAX_BYTES:
                    continue
                with ruta.open("rb") as f:
                    cabecera = f.read(4096)
            except OSError:
                continue
            if CLAVE.search(cabecera):
                encontradas.append(ruta)
                if len(encontradas) >= MAX_SPECS:
                    return encontradas
    return encontradas


def normalizar(resultados: list, repo: Path) -> list[dict]:
    hallazgos = []
    for r in resultados:
        if not isinstance(r, dict):
            continue
        inicio = ((r.get("range") or {}).get("start") or {})
        fuente = Path(str(r.get("source") or ""))
        try:
            ruta = str(fuente.relative_to(repo))
        except ValueError:
            ruta = fuente.name
        hallazgos.append(dict(rule="spectral/" + str(r.get("code") or "regla")[:120],
                              message=str(r.get("message") or "")[:500],
                              severity=SEVERIDAD.get(r.get("severity"), "info"), path=ruta[:300],
                              line=(inicio.get("line") or 0) + 1 if isinstance(inicio.get("line"), int) else 0))
    return hallazgos


def correr_spectral(binario: Path, repo: Path, temporal: Path) -> dict:
    specs = especificaciones(repo)
    artefacto = {"engine": "spectral", "schema": 1, "findings": [], "specs": [str(s.relative_to(repo)) for s in specs]}
    if not specs:
        return {**artefacto, "skipped": SIN_SPEC}
    reglas = temporal / "spectral.yaml"
    reglas.write_text('extends: ["spectral:oas"]\n')  # Reglas propias: un .spectral.yaml del repo no las cambia.
    for i, spec in enumerate(specs):
        salida = temporal / f"spectral-{i}.json"
        r = subprocess.run([str(binario), "lint", str(spec), "--ruleset", str(reglas), "--format", "json",
                            "--output", str(salida), "--quiet"], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=600)
        if r.returncode not in (0, 1) or not salida.is_file():
            raise RuntimeError("Spectral no pudo analizar " + spec.name)
        artefacto["findings"] += normalizar(json.loads(salida.read_bytes() or b"[]"), repo)
    return artefacto
