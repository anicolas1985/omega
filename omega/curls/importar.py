"""Catálogo de pruebas curl listas para cargar (omega/curls/plantillas/*.json) y su carga en un nodo del catálogo.

Desde la pantalla: Ajustes → Pruebas curl → Catálogo de pruebas. Desde el Core, sin pantalla:
  kubectl -n omega-system exec deploy/omega-core -- python3 -m omega.curls.importar \
      --plantilla sonarqube --objeto cat-... --host sonar.banco.local [--agregar-host]

Cada plantilla trae el host del servicio como un marcador (por ejemplo SONAR_HOST) que se reemplaza por el host real.
Las pruebas que ya existen en el nodo con el mismo nombre se saltean, así que cargar dos veces no duplica nada.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from . import almacen

PLANTILLAS = Path(__file__).with_name("plantillas")
_RE_PLANTILLA = re.compile(r"^[a-z][a-z0-9-]{0,40}$")


def _leer(plantilla: str) -> dict:
    if not isinstance(plantilla, str) or not _RE_PLANTILLA.match(plantilla) or not (PLANTILLAS / f"{plantilla}.json").is_file():
        raise almacen.EntradaInvalida("plantilla: no existe en el catálogo de pruebas")
    return json.loads((PLANTILLAS / f"{plantilla}.json").read_text(encoding="utf-8"))


def catalogo() -> list[dict]:
    """Las plantillas disponibles, con el nombre, la descripción y la severidad de cada prueba, y la prueba completa
    (con el marcador del host sin reemplazar) para poder abrirla en el editor sin cargarla antes."""
    salida = []
    for archivo in sorted(PLANTILLAS.glob("*.json")):
        p = _leer(archivo.stem)
        salida.append({"id": archivo.stem, "nombre": p["nombre"], "marcador": p["marcador"],
                       "pruebas": [{"nombre": x["nombre"], "descripcion": x.get("descripcion", ""),
                                    "severidad": x.get("severidad", "media"), "pasos": len(x["pasos"]), "prueba": x}
                                   for x in p["pruebas"]]})
    return salida


def importar(plantilla: str, objeto: str, host: str, agregar_host: bool = False, nombres=None,
             actor: str = "importar") -> dict:
    """Carga en `objeto` las pruebas de la plantilla (todas, o solo las de `nombres`). `agregar_host` es la
    confirmación explícita para sumar el host a los permitidos globales cuando todavía no está."""
    p = _leer(plantilla)
    host = host.strip().lower() if isinstance(host, str) else ""
    if not almacen._RE_HOST.match(host):
        raise almacen.EntradaInvalida(f"host: «{host}» no es un nombre de host válido (sin https:// ni ruta)")
    if nombres is not None and not (isinstance(nombres, list) and all(isinstance(n, str) for n in nombres)):
        raise almacen.EntradaInvalida("nombres: tiene que ser una lista de nombres de prueba")
    elegidas = [x for x in p["pruebas"] if nombres is None or x["nombre"] in nombres]
    if not elegidas:
        raise almacen.EntradaInvalida("Elegí al menos una prueba de la plantilla")
    almacen._objeto(objeto)
    if host not in almacen.hosts_globales():
        if not agregar_host:
            raise almacen.EntradaInvalida(f"{host} no está en los hosts permitidos globales: confirmá que se agregue")
        almacen.guardar_hosts_globales(almacen.hosts_globales() + [host])
    elegidas = json.loads(json.dumps(elegidas).replace(p["marcador"], host))
    existentes = {x["prueba"]["nombre"] for x in almacen.listar(objeto)}
    creadas = [almacen.guardar(objeto, x, actor)["id"] for x in elegidas if x["nombre"] not in existentes]
    return {"creadas": len(creadas), "salteadas": len(elegidas) - len(creadas), "ids": creadas}


def main(argv=None) -> int:
    a = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    a.add_argument("--plantilla", required=True, help="nombre de la plantilla, por ejemplo sonarqube")
    a.add_argument("--objeto", required=True, help="id del nodo del catálogo (cat-...)")
    a.add_argument("--host", required=True, help="host real del servicio, sin https://")
    a.add_argument("--agregar-host", action="store_true", help="agrega el host a los permitidos globales si falta")
    r = a.parse_args(argv)
    print(json.dumps(importar(r.plantilla, r.objeto, r.host, r.agregar_host), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
