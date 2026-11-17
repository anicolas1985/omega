"""Colecciones lógicas de repositorios.

Un repo puede estar en varias colecciones. Su ubicación física y su identidad
en informes/DefectDojo no cambian. El archivo se escribe atómicamente bajo el
mismo bloqueo que usa la programación, para coordinar web y tareas del servicio.
"""
from __future__ import annotations

import re
import unicodedata
from pathlib import Path

from . import programacion as prog
from . import repos

SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
LIMITE_COLECCIONES = 100


class ErrorColeccion(ValueError):
    """Nombre, formato o pertenencia inválidos."""


def identificador(nombre: str) -> str:
    """Nombre visible -> ID estable apto para URL, sin aceptar rutas."""
    normal = unicodedata.normalize("NFKD", nombre.strip().lower())
    normal = "".join(c for c in normal if not unicodedata.combining(c))
    normal = re.sub(r"[^a-z0-9_-]+", "-", normal).strip("-")
    if not SLUG.fullmatch(normal[:64]):
        raise ErrorColeccion("La colección necesita un nombre válido (letras o números).")
    return normal[:64]


def cargar(config: Path) -> dict[str, dict]:
    """Leer sin reescribir; no ocultar corrupción ni aceptar un esquema inesperado."""
    datos = prog.leer(config / "colecciones.json", {"version": 1, "colecciones": {}})
    if not isinstance(datos, dict) or datos.get("version") != 1 or not isinstance(datos.get("colecciones"), dict):
        raise ErrorColeccion("colecciones.json no tiene un formato válido")
    salida = {}
    for clave, valor in datos["colecciones"].items():
        if not isinstance(clave, str) or not SLUG.fullmatch(clave):
            raise ErrorColeccion("colecciones.json tiene un identificador inválido")
        if not isinstance(valor, dict) or not isinstance(valor.get("nombre"), str) or not isinstance(valor.get("repos"), list):
            raise ErrorColeccion(f"Colección {clave}: datos inválidos")
        nombre = valor["nombre"].strip()
        lista = valor["repos"]
        if not nombre or len(nombre) > 100 or len(lista) > 10000 or any(
            not isinstance(r, str) or not repos.nombre_valido(r) for r in lista
        ) or len(lista) != len(set(lista)):
            raise ErrorColeccion(f"Colección {clave}: nombre o repos inválidos")
        salida[clave] = {"nombre": nombre, "repos": sorted(lista)}
    if len(salida) > LIMITE_COLECCIONES:
        raise ErrorColeccion("Hay demasiadas colecciones")
    return salida


def _guardar(config: Path, datos: dict[str, dict]) -> None:
    prog.escribir(config / "colecciones.json", {"version": 1, "colecciones": datos})


def crear(config: Path, nombre: str) -> str:
    nombre = nombre.strip()
    if not nombre or len(nombre) > 100:
        raise ErrorColeccion("Indicá un nombre de colección de hasta 100 caracteres.")
    clave = identificador(nombre)
    with prog.bloqueo(config):
        datos = cargar(config)
        if clave in datos:
            raise ErrorColeccion("Ya existe una colección con ese nombre.")
        if len(datos) >= LIMITE_COLECCIONES:
            raise ErrorColeccion("Se alcanzó el límite de colecciones.")
        datos[clave] = {"nombre": nombre, "repos": []}
        _guardar(config, datos)
    return clave


def validar_destino(config: Path, clave: str) -> None:
    """Se usa antes de recibir archivos de cientos de MB."""
    if clave and clave not in cargar(config):
        raise ErrorColeccion("La colección seleccionada no existe.")


def asignar(config: Path, base_repos: Path, clave: str, nombres: list[str]) -> None:
    """Múltiples pertenencias sin duplicar carpetas ni resultados."""
    if not clave:
        return
    for nombre in nombres:
        repos.ruta_de(base_repos, nombre)
    with prog.bloqueo(config):
        datos = cargar(config)
        if clave not in datos:
            raise ErrorColeccion("La colección seleccionada no existe.")
        datos[clave]["repos"] = sorted(set(datos[clave]["repos"]) | set(nombres))
        _guardar(config, datos)


def quitar(config: Path, clave: str, nombre: str) -> None:
    if not repos.nombre_valido(nombre):
        raise ErrorColeccion("Nombre de repo inválido.")
    with prog.bloqueo(config):
        datos = cargar(config)
        if clave not in datos:
            raise ErrorColeccion("La colección no existe.")
        datos[clave]["repos"] = [r for r in datos[clave]["repos"] if r != nombre]
        _guardar(config, datos)


def borrar(config: Path, clave: str) -> None:
    with prog.bloqueo(config):
        datos = cargar(config)
        if clave not in datos:
            raise ErrorColeccion("La colección no existe.")
        del datos[clave]
        _guardar(config, datos)


def retirar_repo(config: Path, nombre: str) -> None:
    """Eliminar únicamente referencias, nunca otros repositorios o informes."""
    with prog.bloqueo(config):
        datos = cargar(config)
        cambio = False
        for valor in datos.values():
            if nombre in valor["repos"]:
                valor["repos"].remove(nombre)
                cambio = True
        if cambio:
            _guardar(config, datos)


def de_repo(config: Path, nombre: str) -> list[tuple[str, str]]:
    return [(clave, valor["nombre"]) for clave, valor in cargar(config).items() if nombre in valor["repos"]]
