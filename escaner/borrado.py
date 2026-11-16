"""Borrado de escaneos desde la web: uno solo o todos los de un repo.

Borra la carpeta del escaneo, su .zip, sus líneas del historial y sus logs, y deja `ultimo.txt` apuntando al
escaneo más nuevo que quede (o borra la carpeta del repo si no queda ninguno). No toca nada fuera de las carpetas de
informes e historial, ni un repo que se está escaneando en este momento. El informe único lo rehace quien llama.
"""
from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from . import programacion as prog
from .archivos import NOMBRE_ESCANEO

SEGMENTO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


class ErrorBorrado(Exception):
    """Lo pedido no se puede borrar (no existe, nombre inválido o se está escaneando)."""


@dataclass
class Plan:
    """Lo que se va a borrar, para mostrarlo antes de confirmar."""
    repo: str
    escaneos: list[str] = field(default_factory=list)   # nombres de carpeta de escaneo
    corridas: int = 0
    logs: list[str] = field(default_factory=list)
    bytes: int = 0


def _carpeta_repo(informes: Path, repo: str) -> Path:
    if not SEGMENTO.match(repo or ""):
        raise ErrorBorrado(f"nombre de repo inválido: {repo!r}")
    carpeta = informes / repo
    if not carpeta.is_dir() or carpeta.is_symlink() or carpeta.resolve().parent != informes.resolve():
        raise ErrorBorrado(f"no hay escaneos del repo {repo!r}")
    return carpeta


def _escaneando(historial: Path, repo: str) -> bool:
    progreso = prog.leer(historial / "en_curso.json", {})
    return isinstance(progreso, dict) and progreso.get("repo") == repo and progreso.get("etapa") != "terminado"


def _tamanio(ruta: Path) -> int:
    if ruta.is_file():
        return ruta.stat().st_size
    return sum(p.stat().st_size for p in ruta.rglob("*") if p.is_file() and not p.is_symlink())


def _es_de(corrida: dict, repo: str, escaneo: str | None) -> bool:
    informe = corrida.get("informe") or ""
    if escaneo is not None:
        return informe == f"{repo}/{escaneo}"
    # todo el repo: sus informes y también las corridas que fallaron antes de dejar informe
    return informe.startswith(f"{repo}/") or (not informe and str(corrida.get("repo", "")).rstrip("/").split("/")[-1] == repo)


def _logs_de(historial: Path, corridas: list[dict]) -> list[Path]:
    logs = []
    for corrida in corridas:
        log = corrida.get("log") or ""
        ruta = (historial / log).resolve()
        if log and ruta.is_file() and ruta.parent == (historial / "logs").resolve():
            logs.append(ruta)
    return logs


def _leer_corridas(historial: Path) -> list[dict]:
    try:
        lineas = (historial / "corridas.jsonl").read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    corridas = []
    for linea in lineas:
        try:
            dato = json.loads(linea)
        except ValueError:
            continue
        if isinstance(dato, dict):
            corridas.append(dato)
    return corridas


def planear(informes: Path, historial: Path, repo: str, escaneo: str | None = None) -> Plan:
    carpeta = _carpeta_repo(informes, repo)
    if escaneo is not None:
        if not NOMBRE_ESCANEO.match(escaneo or "") or not (carpeta / escaneo).is_dir():
            raise ErrorBorrado(f"no existe el escaneo {repo}/{escaneo}")
        escaneos = [escaneo]
    else:
        escaneos = sorted(p.name for p in carpeta.iterdir() if p.is_dir() and NOMBRE_ESCANEO.match(p.name))
    corridas = [c for c in _leer_corridas(historial) if _es_de(c, repo, escaneo)]
    plan = Plan(repo, escaneos, len(corridas), [str(l.name) for l in _logs_de(historial, corridas)])
    for nombre in escaneos:
        plan.bytes += _tamanio(carpeta / nombre)
        zip_ = carpeta / f"{nombre}.zip"
        if zip_.is_file():
            plan.bytes += zip_.stat().st_size
    return plan


def borrar(informes: Path, historial: Path, repo: str, escaneo: str | None = None) -> Plan:
    if _escaneando(historial, repo):
        raise ErrorBorrado(f"{repo} se está escaneando ahora: esperá a que termine para borrar")
    plan = planear(informes, historial, repo, escaneo)
    carpeta = informes / repo
    for nombre in plan.escaneos:
        shutil.rmtree(carpeta / nombre, ignore_errors=True)
        (carpeta / f"{nombre}.zip").unlink(missing_ok=True)
        if (carpeta / nombre).exists():
            raise ErrorBorrado(f"no se pudo borrar {repo}/{nombre} (permisos)")
    sacadas = prog.quitar_corridas(historial, lambda c: _es_de(c, repo, escaneo))
    for log in _logs_de(historial, sacadas):
        log.unlink(missing_ok=True)
    quedan = sorted(p.name for p in carpeta.iterdir() if p.is_dir() and NOMBRE_ESCANEO.match(p.name))
    if quedan:
        (carpeta / "ultimo.txt").write_text(quedan[-1] + "\n", encoding="utf-8")
    else:
        shutil.rmtree(carpeta, ignore_errors=True)
    return plan
