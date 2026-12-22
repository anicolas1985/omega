"""Inventario de datos de la base SQLite, generado desde el esquema real.

Crea una base temporal vacía ejecutando los inicializadores reales de cada módulo (en un subproceso con
`OMEGA_DATA` apuntando a un directorio temporal), lee el esquema con `sqlite_master` y los `PRAGMA`, y lo cruza con el
registro de clasificación de `omega/inventario_bd_registro.py`. No abre ni lee ninguna base real: no hay forma de que
imprima datos de una instalación.

Como programa (`python3 -m omega.inventario_bd`):
    (sin argumentos)  escribe docs/seguridad/inventario-datos-bd.md
    --verificar       falla si el archivo versionado no coincide con lo generado
tests/test_inventario_bd.py falla si lo versionado se desvía o si una columna queda sin clasificar.
"""
from __future__ import annotations

import contextlib
import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
from collections import defaultdict

from . import esquemas_api, inventario_bd_registro as registro, migraciones

RAIZ = pathlib.Path(__file__).resolve().parent.parent
ARCHIVO = RAIZ / "docs" / "seguridad" / "inventario-datos-bd.md"
COMANDO = "python3 -m omega.inventario_bd"
COMANDO_API = "python3 -m omega.openapi inventario"
NOMBRES_DE_SECRETO = ("password", "pw_hash", "token", "secret", "salt", "totp", "key", "hash")
ORDEN_DE_CLASES = list(esquemas_api.DATOS)


# ------------------------------------------------------------------ esquema real

def _crear_base_vacia() -> None:
    """Corre los inicializadores reales, en el orden de `api.main` más los de creación diferida."""
    from . import (alcance, auth, avisos, catalog, data, defectdojo, informes_guardados, inteligencia, oidc)
    from .web import control_library, git_source, pipeline, schedules
    data.initialize()  # incluye variants, curls, bases y migraciones
    auth.initialize()
    informes_guardados.initialize()
    alcance.initialize()
    inteligencia.initialize()
    defectdojo.initialize()
    avisos.initialize()
    oidc.initialize()
    pipeline.initialize()
    schedules.initialize()
    with data.connect() as con:
        catalog.portfolio_schema(con)
    git_source.allowed_providers()  # crea v3_git_policy al primer uso
    catalog.one = lambda _id: {"kind": "product"}  # solo en este subproceso: evita crear un producto de prueba
    control_library.controls(product="inventario")  # crea product_check_defaults al primer uso


def _leer_esquema(ruta: pathlib.Path) -> dict:
    con = sqlite3.connect(f"file:{ruta}?mode=ro", uri=True)
    try:
        tablas = [r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        esquema = {"version": con.execute("PRAGMA user_version").fetchone()[0], "tablas": {}, "vistas": {}}
        for tabla in tablas:
            columnas = [{"nombre": c[1], "tipo": c[2] or "", "obligatoria": bool(c[3]), "defecto": c[4], "pk": c[5]}
                        for c in con.execute("SELECT * FROM pragma_table_info(?)", (tabla,))]
            claves = [{"desde": f[3], "tabla": f[2], "hacia": f[4]} for f in con.execute("SELECT * FROM pragma_foreign_key_list(?)", (tabla,))]
            indices = []
            for i in con.execute("SELECT * FROM pragma_index_list(?)", (tabla,)):
                if i[3] == "pk":
                    continue
                indices.append({"nombre": i[1], "unico": bool(i[2]),
                                "columnas": [c[2] for c in con.execute("SELECT * FROM pragma_index_info(?)", (i[1],))]})
            disparadores = [r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name=? ORDER BY name", (tabla,))]
            esquema["tablas"][tabla] = {"columnas": columnas, "claves_foraneas": claves,
                                        "indices": sorted(indices, key=lambda i: i["nombre"]),
                                        "disparadores": disparadores}
        for nombre, in con.execute("SELECT name FROM sqlite_master WHERE type='view' ORDER BY name"):
            esquema["vistas"][nombre] = [c[1] for c in con.execute("SELECT * FROM pragma_table_info(?)", (nombre,))]
        return esquema
    finally:
        con.close()


def esquema_real() -> dict:
    """Esquema de una base recién creada por el código, en un subproceso con su propio directorio de datos."""
    with tempfile.TemporaryDirectory(prefix="omega-inventario-") as carpeta:
        entorno = {"PATH": os.environ.get("PATH", ""), "OMEGA_DATA": carpeta, "PYTHONPATH": str(RAIZ),
                   "PYTHONDONTWRITEBYTECODE": "1", "HOME": carpeta}
        proceso = subprocess.run([sys.executable, "-m", "omega.inventario_bd", "--crear-base-vacia"], cwd=RAIZ,
                                 env=entorno, capture_output=True, text=True, timeout=120, check=False)
        if proceso.returncode:
            raise RuntimeError("No se pudo crear la base vacía: " + proceso.stderr.strip()[-500:])
        return _leer_esquema(pathlib.Path(carpeta) / "omega-v2.sqlite3")


# ------------------------------------------------------------------ cruce con el registro

def clase_de(tabla: str, columna: str) -> str | None:
    valor = registro.TABLAS.get(tabla, {}).get("columnas", {}).get(columna)
    return valor[0] if isinstance(valor, tuple) else valor


def nota_de(tabla: str, columna: str) -> str:
    valor = registro.TABLAS.get(tabla, {}).get("columnas", {}).get(columna)
    return valor[1] if isinstance(valor, tuple) else ""


def diferencias(esquema: dict) -> list[str]:
    """Problemas entre el esquema real y el registro; vacío si todo cuadra."""
    problemas = []
    for tabla, detalle in esquema["tablas"].items():
        if tabla not in registro.TABLAS:
            problemas.append(f"Tabla sin registrar: {tabla}")
            continue
        reales = {c["nombre"] for c in detalle["columnas"]}
        for columna in sorted(reales - set(registro.TABLAS[tabla]["columnas"])):
            problemas.append(f"Columna sin clasificar: {tabla}.{columna}")
        for columna in sorted(set(registro.TABLAS[tabla]["columnas"]) - reales):
            problemas.append(f"Clasificación huérfana (la columna ya no existe): {tabla}.{columna}")
    for tabla in sorted(set(registro.TABLAS) - set(esquema["tablas"])):
        problemas.append(f"Tabla registrada que ya no existe: {tabla}")
    for tabla, columnas in registro.TABLAS.items():
        for columna in columnas["columnas"]:
            if clase_de(tabla, columna) not in esquemas_api.DATOS:
                problemas.append(f"Clase fuera del vocabulario: {tabla}.{columna} = {clase_de(tabla, columna)!r}")
    if set(esquema["tablas"]) != set(migraciones.TABLAS):
        problemas.append("Las tablas creadas no coinciden con `migraciones.TABLAS`: "
                         + ", ".join(sorted(set(esquema["tablas"]) ^ set(migraciones.TABLAS))))
    return problemas


# ------------------------------------------------------------------ documento

def _celda(texto: object) -> str:
    return str(texto).replace("|", "\\|").replace("\n", " ")


def _clave(columna: dict) -> str:
    return f"PK{columna['pk']}" if columna["pk"] else ""


def _endpoints(tabla: str) -> list[str]:
    datos = registro.TABLAS[tabla]
    salida = []
    if datos["lee"]:
        salida.append("- Lee: " + ", ".join(f"`{r}`" for r in datos["lee"]))
    if datos["escribe"]:
        salida.append("- Escribe: " + ", ".join(f"`{r}`" for r in datos["escribe"]))
    if datos["nota_endpoints"]:
        salida.append("- " + datos["nota_endpoints"])
    if not salida:
        salida.append("- No determinado.")
    elif not datos["nota_endpoints"] and not (datos["lee"] and datos["escribe"]):
        salida.append("- " + ("Escritura" if datos["lee"] else "Lectura") + ": no determinado por ruta.")
    return salida


def documento(esquema: dict | None = None) -> str:
    esquema = esquema or esquema_real()
    problemas = diferencias(esquema)
    if problemas:
        raise ValueError("El registro no coincide con el esquema:\n" + "\n".join(problemas))
    tablas = esquema["tablas"]
    por_clase: dict[str, dict[str, int]] = {c: defaultdict(int) for c in ORDEN_DE_CLASES}
    total_columnas = 0
    for tabla, detalle in tablas.items():
        for columna in detalle["columnas"]:
            por_clase[clase_de(tabla, columna["nombre"])][tabla] += 1
            total_columnas += 1

    s = ["# Inventario de datos de la base", "",
         f"Generado con `{COMANDO}` desde el esquema real de la base SQLite: crea una base vacía con los inicializadores de "
         "cada módulo y lee `sqlite_master` y los `PRAGMA`, así que no puede quedar desfasado del código. No lee datos de "
         "ninguna base real. La clasificación y los metadatos de cada tabla salen de `omega/inventario_bd_registro.py` y usan "
         "el mismo vocabulario que el inventario de la API ([inventario-datos-api.md](inventario-datos-api.md)). "
         "No se edita a mano: `tests/test_inventario_bd.py` falla si se desvía.", "",
         f"{len(tablas)} tablas, {total_columnas} columnas, {len(esquema['vistas'])} vista y "
         f"{sum(len(t['disparadores']) for t in tablas.values())} triggers. Versión del esquema (`PRAGMA user_version`): "
         f"{esquema['version']}. Para regenerar este inventario y el de la API: `{COMANDO}` y `{COMANDO_API}`.", "",
         "## Resumen por clasificación", "",
         "| Clasificación | Columnas | Tablas | Significado |", "|---|---|---|---|"]
    for clase in ORDEN_DE_CLASES:
        cuentas = por_clase[clase]
        s.append(f"| {clase} | {sum(cuentas.values())} | {len(cuentas)} | {_celda(esquemas_api.DATOS[clase])} |")
    for clase, titulo in (("credencial", "Credenciales"), ("personal", "Datos personales")):
        s += ["", f"### {titulo}: dónde están", "", "| Tabla | Columnas | Protección en reposo |", "|---|---|---|"]
        for tabla in sorted(por_clase[clase]):
            columnas = ", ".join(f"`{c['nombre']}`" for c in tablas[tabla]["columnas"]
                                 if clase_de(tabla, c["nombre"]) == clase)
            s.append(f"| `{tabla}` | {columnas} | {_celda(registro.TABLAS[tabla]['proteccion'])} |")

    s += ["", "## Respaldo", "", registro.RESPALDO + " Todo lo que está en este inventario entra en el respaldo, "
          "que se escribe como `tar.gz` sin cifrar.", "", "## Hallazgos del relevamiento", "",
          "Datos sensibles en claro o sin plazo de conservación que surgieron al clasificar. Los que ya tienen un cambio lo dicen en el título.", ""]
    for i, (titulo, afectadas, detalle, recomendacion) in enumerate(registro.HALLAZGOS, 1):
        s += [f"### H{i}. {titulo}", "", f"- Tablas: {afectadas}", f"- Qué se vio: {detalle}",
              f"- Recomendación: {recomendacion}", ""]

    s += ["## Relaciones entre tablas", ""]
    declaradas = [(t, f) for t, d in tablas.items() for f in d["claves_foraneas"]]
    if declaradas:
        s.append("Claves foráneas declaradas:")
        s += [f"- `{t}.{f['desde']}` → `{f['tabla']}.{f['hacia']}`" for t, f in sorted(declaradas, key=str)]
    else:
        s.append("La base no declara claves foráneas (`PRAGMA foreign_key_list` vacío en todas las tablas). "
                 "Las relaciones que usa el código, y que hoy nada hace cumplir, son estas:")
    s.append("")
    s += [f"- `{a}` → `{b}`" for a, b in registro.RELACIONES]

    s += ["", "## Vistas", ""]
    s += [f"- `{nombre}`: {', '.join(f'`{c}`' for c in columnas)}" for nombre, columnas in esquema["vistas"].items()]

    s += ["", "## Detalle por tabla", ""]
    for tabla in sorted(tablas):
        datos, detalle = registro.TABLAS[tabla], tablas[tabla]
        s += [f"### `{tabla}`", "", datos["proposito"], "",
              f"- Retención y borrado: {datos['retencion']}",
              f"- Respaldo: {registro.RESPALDO}",
              f"- Protección en reposo: {datos['proteccion']}"]
        if detalle["disparadores"]:
            s.append("- Triggers: " + ", ".join(f"`{t}`" for t in detalle["disparadores"]))
        if detalle["indices"]:
            s.append("- Índices: " + ", ".join(
                f"`{i['nombre']}` ({'único, ' if i['unico'] else ''}{', '.join(i['columnas'])})" for i in detalle["indices"]))
        s += ["", "Endpoints:", ""] + _endpoints(tabla)
        s += ["", "| Columna | Tipo | Nulo | Clave | Clasificación | Notas |", "|---|---|---|---|---|---|"]
        for c in detalle["columnas"]:
            nota = nota_de(tabla, c["nombre"])
            excepcion = registro.EXCEPCIONES_DE_NOMBRE.get((tabla, c["nombre"]))
            if excepcion:
                nota = (nota + " " if nota else "") + "Nombre parecido a un secreto: " + excepcion
            s.append(f"| `{c['nombre']}` | {c['tipo'] or '-'} | {'no' if c['obligatoria'] or c['pk'] else 'sí'} | "
                     f"{_clave(c)} | {clase_de(tabla, c['nombre'])} | {_celda(nota)} |")
        s.append("")
    return "\n".join(s).rstrip("\n") + "\n"


def main(argumentos: list[str]) -> int:
    orden = argumentos[0] if argumentos else ""
    if orden == "--crear-base-vacia":
        with contextlib.redirect_stdout(sys.stderr):  # los inicializadores imprimen avisos
            _crear_base_vacia()
        return 0
    if orden == "":
        ARCHIVO.write_text(documento(), encoding="utf-8")
        return 0
    if orden == "--verificar":
        if not ARCHIVO.is_file() or ARCHIVO.read_text(encoding="utf-8") != documento():
            print(f"{ARCHIVO.relative_to(RAIZ)} está desactualizado. Regeneralo con: {COMANDO}", file=sys.stderr)
            return 1
        return 0
    print(f"Uso: {COMANDO} [--verificar]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
