"""KEV (CISA) y EPSS (FIRST): descarga con copia local de respaldo.

Por la red solo viajan identificadores de CVE, nunca código ni rutas.
"""
from __future__ import annotations

import http.client
import json
import re
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from .archivos import ahora_utc, escribir_json, leer_json
from .errores import ArchivoDemasiadoGrande, SalidaIlegible

URL_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
URL_EPSS = "https://api.first.org/data/v1/epss"
MB = 1024 * 1024
LIMITE_KEV = 30 * MB
LIMITE_EPSS = 5 * MB
LOTE_EPSS = 100
MAXIMO_CVES = 5000
MAXIMO_CACHE_EPSS = 50_000
TIMEOUT_RED = 20
CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
# Errores esperables de red y de formato; cualquier otro es un bug y debe verse.
ERRORES_RED = (OSError, http.client.HTTPException, ValueError, SalidaIlegible, ArchivoDemasiadoGrande)


@dataclass(frozen=True)
class Inteligencia:
    kev: frozenset[str]
    epss: dict[str, float]
    fuente_kev: str
    fuente_epss: str
    avisos: tuple[str, ...]


def descargar_json(url: str, limite: int, timeout: int = TIMEOUT_RED) -> object:
    if not url.startswith("https://"):
        raise ValueError(f"solo se permiten URLs https: {url}")
    pedido = urllib.request.Request(url, headers={"User-Agent": "omega", "Accept": "application/json"})
    with urllib.request.urlopen(pedido, timeout=timeout) as respuesta:
        cuerpo = respuesta.read(limite + 1)
    if len(cuerpo) > limite:
        raise ArchivoDemasiadoGrande(f"la respuesta de {url} supera {limite} bytes")
    return json.loads(cuerpo)


def cves_validos(cves: Iterable[str]) -> list[str]:
    return sorted({c for c in cves if isinstance(c, str) and CVE.match(c)})[:MAXIMO_CVES]


def cves_de_kev(datos: object) -> frozenset[str]:
    if not isinstance(datos, dict) or not isinstance(datos.get("vulnerabilities"), list):
        raise SalidaIlegible("el catálogo KEV no tiene el formato esperado")
    return frozenset(v["cveID"] for v in datos["vulnerabilities"]
                     if isinstance(v, dict) and isinstance(v.get("cveID"), str) and CVE.match(v["cveID"]))


def puntajes_de_epss(datos: object) -> dict[str, float]:
    if not isinstance(datos, dict) or not isinstance(datos.get("data"), list):
        raise SalidaIlegible("la respuesta de EPSS no tiene el formato esperado")
    puntajes = {}
    for fila in datos["data"]:
        if not isinstance(fila, dict) or not CVE.match(str(fila.get("cve", ""))):
            continue
        try:
            valor = float(fila.get("epss"))
        except (TypeError, ValueError):
            continue
        if 0.0 <= valor <= 1.0:
            puntajes[fila["cve"]] = valor
    return puntajes


def _cargar_cache(ruta: Path) -> dict | None:
    if not ruta.is_file():
        return None
    try:
        datos = leer_json(ruta, LIMITE_KEV)
    except (SalidaIlegible, ArchivoDemasiadoGrande, OSError):
        return None
    return datos if isinstance(datos, dict) else None


def _guardar_cache(ruta: Path, datos: dict, avisos: list[str]) -> None:
    try:
        escribir_json(ruta, datos)
    except OSError as error:
        avisos.append(f"No se pudo guardar la copia local {ruta.name}: {error.strerror}")


def obtener_kev(cache: Path, descargar: Callable[..., object], avisos: list[str]) -> tuple[frozenset[str], str]:
    ruta = cache / "kev.json"
    try:
        kev = cves_de_kev(descargar(URL_KEV, LIMITE_KEV))
        _guardar_cache(ruta, {"actualizado": ahora_utc().isoformat(), "cves": sorted(kev)}, avisos)
        return kev, "en vivo"
    except ERRORES_RED as error:
        guardado = _cargar_cache(ruta)
        if guardado and isinstance(guardado.get("cves"), list):
            avisos.append(f"KEV no disponible ({error}); se usó la copia local del {guardado.get('actualizado', '?')[:10]}")
            return frozenset(c for c in guardado["cves"] if isinstance(c, str)), f"copia local {guardado.get('actualizado', '')[:10]}"
        avisos.append(f"KEV no disponible ({error}) y no hay copia local: P0 no se pudo evaluar")
        return frozenset(), "sin datos"


def obtener_epss(cves: list[str], cache: Path, descargar: Callable[..., object], avisos: list[str]) -> tuple[dict[str, float], str]:
    ruta = cache / "epss.json"
    guardado = _cargar_cache(ruta) or {}
    puntajes = {k: v for k, v in (guardado.get("puntajes") or {}).items() if isinstance(v, (int, float))}
    if not cves:
        return {}, "sin CVE que consultar"
    fallidos = 0
    ultimo_error: Exception | None = None
    for inicio in range(0, len(cves), LOTE_EPSS):
        lote = cves[inicio:inicio + LOTE_EPSS]
        try:
            puntajes.update(puntajes_de_epss(descargar(f"{URL_EPSS}?cve={','.join(lote)}&limit={LOTE_EPSS}", LIMITE_EPSS)))
        except ERRORES_RED as error:
            fallidos += 1
            ultimo_error = error
    if fallidos:
        avisos.append(f"EPSS: fallaron {fallidos} consulta(s) ({ultimo_error}); se usó la copia local para esos CVE")
    else:
        if len(puntajes) > MAXIMO_CACHE_EPSS:
            puntajes = {c: puntajes[c] for c in cves if c in puntajes}
        _guardar_cache(ruta, {"actualizado": ahora_utc().isoformat(), "puntajes": puntajes}, avisos)
    fuente = "en vivo" if not fallidos else ("parcial con copia local" if fallidos * LOTE_EPSS < len(cves) else "copia local")
    return {c: puntajes[c] for c in cves if c in puntajes}, fuente


def obtener_inteligencia(cves: Iterable[str], cache: Path, desactivada: bool,
                         descargar: Callable[..., object] = descargar_json) -> Inteligencia:
    if desactivada:
        return Inteligencia(frozenset(), {}, "desactivada", "desactivada",
                            ("KEV y EPSS desactivados (--sin-kev): la prioridad sale solo de la severidad",))
    avisos: list[str] = []
    kev, fuente_kev = obtener_kev(cache, descargar, avisos)
    epss, fuente_epss = obtener_epss(cves_validos(cves), cache, descargar, avisos)
    return Inteligencia(kev, epss, fuente_kev, fuente_epss, tuple(avisos))
