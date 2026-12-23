"""Migración de las variables manuales por nodo (tabla `curl_variables`, ya eliminada).

Antes, cada nodo del catálogo podía guardar variables propias (por ejemplo una IP) que sus repositorios heredaban. Ahora
OMEGA solo completa las variables del sistema (omega/curls/variables.py: DEL_SISTEMA) y quien arma la prueba escribe la IP,
el host y el puerto literales dentro del curl. Para no perder nada en silencio:

- Si una prueba usa una variable manual y el valor se conoce sin ambigüedad (el del nodo de la prueba o el del ancestro más
  cercano), el valor literal se escribe en la prueba, en una revisión nueva, y la variable se quita de sus declaraciones.
- Si no se puede (el valor existe solo en nodos de abajo, o tiene caracteres que romperían el curl), la prueba queda como
  está y se registra un aviso con la variable y los valores que tenía.
- Las variables que ninguna prueba usaba se registran en los avisos con su nodo y su valor, antes de borrar la tabla.

Los avisos quedan en `storage_settings` (clave `curls_migracion_avisos`) y salen en GET /api/curls.
"""
from __future__ import annotations

import json
import re

from .. import data
from . import variables

CLAVE_AVISOS = "curls_migracion_avisos"
# Valores que se pueden escribir dentro de un curl entre comillas simples o sin comillas sin cambiar su sentido.
_SEGURO = re.compile(r"^[A-Za-z0-9._:/@%+=,~-]{1,200}$")


def _textos(prueba: dict):
    for paso in prueba.get("pasos") or []:
        if isinstance(paso, dict):
            yield paso.get("curl")
            yield from variables._textos(paso.get("criterio"))  # noqa: SLF001


def _sustituir(valor, nombre: str, literal: str):
    marca = "${" + nombre + "}"
    if isinstance(valor, str):
        return valor.replace(marca, literal)
    if isinstance(valor, dict):
        return {k: (v if k in ("regex", "ruta", "patron") else _sustituir(v, nombre, literal)) for k, v in valor.items()}
    if isinstance(valor, list):
        return [_sustituir(v, nombre, literal) for v in valor]
    return valor


def _linea(padres: dict, objeto: str) -> list[str]:
    linea = []
    while objeto and len(linea) < 8:
        linea.append(objeto)
        objeto = padres.get(objeto)
    return linea


def migrar_variables_manuales(con) -> None:
    """Idempotente: sin la tabla no hace nada. Corre dentro de la transacción de la migración."""
    if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='curl_variables'").fetchone():
        return
    filas = con.execute("SELECT objeto, nombre, valor FROM curl_variables ORDER BY objeto, nombre").fetchall()
    valores = {(f[0], f[1]): f[2] for f in filas}
    padres, nombres = {}, {}
    if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='catalog_nodes'").fetchone():
        for f in con.execute("SELECT id, parent_id, name FROM catalog_nodes"):
            padres[f[0]], nombres[f[0]] = f[1], f[2]
    usados, avisos = set(), []
    pruebas = con.execute(
        "SELECT p.id, p.revision, p.objeto, p.prueba FROM curl_pruebas p JOIN (SELECT id, MAX(revision) r FROM curl_pruebas "
        "GROUP BY id) u ON u.id=p.id AND u.r=p.revision WHERE p.borrada=0").fetchall() if con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='curl_pruebas'").fetchone() else []
    for id_, revision, objeto, texto in pruebas:
        prueba = json.loads(texto)
        manuales = set(prueba.get("catalogo") or [])
        for t in _textos(prueba):
            manuales |= variables.usadas(t) if isinstance(t, str) else set()
        manuales -= set(variables.DEL_SISTEMA)
        manuales &= {n for _, n in valores}
        if not manuales:
            continue
        linea = _linea(padres, objeto) or [objeto]
        cambio = False
        for nombre in sorted(manuales):
            propio = next((valores[(n, nombre)] for n in linea if (n, nombre) in valores), None)
            for n in linea:
                if (n, nombre) in valores:
                    usados.add((n, nombre))
            if propio is not None and _SEGURO.match(propio):
                prueba["pasos"] = _sustituir(prueba["pasos"], nombre, propio)
                for clave in ("variables",):
                    if isinstance(prueba.get(clave), dict):
                        prueba[clave].pop(nombre, None)
                prueba["catalogo"] = [n for n in prueba.get("catalogo") or [] if n != nombre]
                cambio = True
                continue
            abajo = {n: v for (n, nom), v in valores.items() if nom == nombre}
            usados.update((n, nombre) for n in abajo)
            detalle = "; ".join(f"{nombres.get(n, n)} = {v}" for n, v in sorted(abajo.items()))
            avisos.append({"tipo": "prueba", "prueba": id_, "variable": nombre, "nombre": prueba.get("nombre", ""),
                           "texto": f"La prueba «{prueba.get('nombre', '')}» usa ${{{nombre}}}, una variable manual que ya no "
                                    f"existe y no se pudo reemplazar sola. Escribí el valor literal en el curl. "
                                    f"Valores que tenía: {detalle or 'ninguno en los nodos de la prueba'}."})
        if cambio:
            if not prueba.get("catalogo"):
                prueba.pop("catalogo", None)
            if not prueba.get("variables"):
                prueba.pop("variables", None)
            con.execute("INSERT INTO curl_pruebas(id,revision,objeto,prueba,creada,creada_por,borrada) VALUES(?,?,?,?,?,?,0)",
                        (id_, revision + 1, objeto, json.dumps(prueba, ensure_ascii=False, sort_keys=True), data.now(),
                         "migracion"))
    for (objeto, nombre), valor in sorted(valores.items()):
        if (objeto, nombre) not in usados:
            avisos.append({"tipo": "sin_uso", "variable": nombre,
                           "texto": f"Variable manual sin uso eliminada: {nombres.get(objeto, objeto)} · {nombre} = {valor}"})
    if avisos:
        con.execute("INSERT INTO storage_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (CLAVE_AVISOS, json.dumps(avisos, ensure_ascii=False)))
    con.execute("DROP TABLE curl_variables")


def avisos_vigentes() -> list[str]:
    """Avisos de la migración que siguen valiendo: los de una prueba solo mientras ella siga usando la variable."""
    with data.connect() as con:
        fila = con.execute("SELECT value FROM storage_settings WHERE key=?", (CLAVE_AVISOS,)).fetchone()
        if not fila:
            return []
        salida = []
        for a in json.loads(fila["value"]):
            if a["tipo"] == "prueba":
                p = con.execute("SELECT prueba, borrada FROM curl_pruebas WHERE id=? ORDER BY revision DESC LIMIT 1",
                                (a["prueba"],)).fetchone()
                if not p or p["borrada"] or ("${" + a["variable"] + "}") not in p["prueba"]:
                    continue
            salida.append(a["texto"])
    return salida
