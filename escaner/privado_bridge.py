"""Puente de Privado OSS: la ejecución requiere Docker, pero Omega NO recibe su socket.

El ejecutor del HOST pasa privado.json por stdin. Solo persistimos metadatos
controlados: tipo de flujo, huella SHA-256 (pseudonimizada, no anonimizada) de IDs, archivo relativo y línea.
Se descartan samples, excerpts, nombres de campos, destinos concretos y violaciones
sin ubicación verificable. Un flujo inferido NO demuestra una fuga de datos.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path, PurePosixPath

from . import repos
from .archivos import NOMBRE_ESCANEO, escribir_json, leer_ultimo, leer_json
from .errores import ErrorConfiguracion, SalidaIlegible
from .modelo import Hallazgo, ResultadoCarril
from .config import instalacion_actual
from .procesamiento import OpcionesProceso, generar_consolidado, procesar_escaneo

MAX_BYTES = 50 * 1024 * 1024
MAX_FLUJOS = 5000
CLASES = {
    "third_parties": "Posible flujo de datos personales hacia un tercero",
    "leakages": "Posible flujo de datos personales hacia un destino de exposición",
    "storages": "Posible flujo de datos personales hacia almacenamiento",
    "internal_apis": "Posible flujo de datos personales hacia API interna",
    "miscellaneous": "Posible flujo de datos personales hacia otro destino",
}
SHA = re.compile(r"^[0-9a-f]{20}$")
MAX_PATH = 260


def _ruta(ruta: object) -> str:
    if not isinstance(ruta, str) or len(ruta) > 2000 or "\x00" in ruta:
        return ""
    texto = ruta.replace("\\", "/")
    if texto.startswith("/app/code/"):
        texto = texto[len("/app/code/"):]
    elif texto.startswith("/"):
        return ""
    partes = PurePosixPath(texto).parts
    if (not partes or len(partes) > 30 or texto.startswith("//")
            or any(p in (".", "..") for p in partes)
            or ":" in texto or any(ord(c) < 32 for c in texto)):
        return ""
    return texto[:MAX_PATH] if len(texto) <= MAX_PATH else ""


def sanear(datos: object) -> dict:
    """Normaliza SOLO relaciones documentadas de dataFlow; jamás devuelve excerpts."""
    if not isinstance(datos, dict) or not isinstance(datos.get("dataFlow"), dict):
        raise SalidaIlegible("Privado OSS: falta la sección dataFlow esperada")
    flujos = datos["dataFlow"]
    salida = []
    vistos = set()
    incompleto = False
    sin_ubicacion = 0
    evaluados = 0
    for tipo in CLASES:
        grupos = flujos.get(tipo, [])
        if not isinstance(grupos, list):
            raise SalidaIlegible("Privado OSS: estructura dataFlow inválida")
        for grupo in grupos:
            if not isinstance(grupo, dict):
                incompleto = True
                continue
            origen = grupo.get("sourceId")
            sumideros = grupo.get("sinks", [])
            if not isinstance(sumideros, list):
                incompleto = True
                continue
            for sumidero in sumideros:
                if not isinstance(sumidero, dict) or not isinstance(sumidero.get("paths", []), list):
                    incompleto = True
                    continue
                destino = sumidero.get("id")
                for camino in sumidero.get("paths", []):
                    evaluados += 1
                    if evaluados > MAX_FLUJOS:
                        incompleto = True
                        break
                    if not isinstance(camino, dict):
                        incompleto = True
                        continue
                    nodos = camino.get("path", [])
                    if not isinstance(nodos, list):
                        incompleto = True
                        continue
                    archivo = ""
                    linea = 0
                    for nodo in reversed(nodos[-100:]):
                        if not isinstance(nodo, dict):
                            continue
                        candidato = _ruta(nodo.get("fileName"))
                        numero = nodo.get("lineNumber")
                        if candidato and isinstance(numero, int) and not isinstance(numero, bool) and 0 < numero <= 10000000:
                            archivo, linea = candidato, numero
                            break
                    if not archivo:
                        sin_ubicacion += 1
                    # IDs pueden contener PII: solo se conserva su hash. No usar pathId:
                    # podría ser un identificador distinto en cada escaneo.
                    cadena = json.dumps([tipo, origen, destino, archivo, linea],
                                        ensure_ascii=True, default=str)
                    identidad = hashlib.sha256(cadena.encode()).hexdigest()[:20]
                    clave = (tipo, identidad, archivo, linea)
                    if clave in vistos:
                        continue
                    vistos.add(clave)
                    salida.append({"tipo": tipo, "id": identidad, "archivo": archivo, "linea": linea})
                if evaluados > MAX_FLUJOS:
                    break
            if evaluados > MAX_FLUJOS:
                break
        if evaluados > MAX_FLUJOS:
            break
    return {
        "version": 1,
        "herramienta": "privado-oss",
        "resultados": salida,
        "truncado": incompleto,
        "sin_ubicacion": sin_ubicacion,
        "flujos_evaluados": min(evaluados, MAX_FLUJOS),
    }


def normalizar(datos: object, _raiz: str) -> list[Hallazgo]:
    """Consume ÚNICAMENTE el JSON saneado; nunca privado.json sin procesar."""
    if not isinstance(datos, dict) or datos.get("version") != 1 or not isinstance(datos.get("resultados"), list):
        raise SalidaIlegible("Privado OSS: salida saneada inválida")
    resultado = []
    if len(datos["resultados"]) > MAX_FLUJOS:
        raise SalidaIlegible("Privado OSS: límite de hallazgos excedido")
    for item in datos["resultados"]:
        if not isinstance(item, dict) or item.get("tipo") not in CLASES or not isinstance(item.get("id"), str) or not SHA.fullmatch(item["id"]):
            raise SalidaIlegible("Privado OSS: hallazgo saneado inválido")
        nombre = item.get("archivo", "")
        if nombre and _ruta(nombre) != nombre:
            raise SalidaIlegible("Privado OSS: ruta inválida en salida saneada")
        linea = item.get("linea", 0)
        if not isinstance(linea, int) or isinstance(linea, bool) or linea < 0 or linea > 10000000:
            raise SalidaIlegible("Privado OSS: número de línea inválido")
        tipo = item["tipo"]
        resultado.append(Hallazgo(tipo="privacidad", regla="PRIVADO_" + tipo.upper() + "_" + item["id"],
                                 titulo=CLASES[tipo], severidad="info", herramientas=("privado-oss",),
                                 archivo=nombre, linea=linea))
    return resultado


def _escaneo(base: Path, repo: str, nombre: str = "") -> Path:
    if not repos.nombre_valido(repo):
        raise ErrorConfiguracion("Nombre de repositorio inválido")
    dir_repo = base / repo
    if dir_repo.is_symlink():
        raise ErrorConfiguracion("Enlace simbólico no permitido en informes")
    ultimo = leer_ultimo(dir_repo)
    if ultimo is None:
        raise ErrorConfiguracion("El repositorio no tiene escaneos finalizados")
    if nombre and (not NOMBRE_ESCANEO.fullmatch(nombre) or nombre != ultimo.name):
        raise ErrorConfiguracion("El escaneo elegido ya no es el último; repetí el análisis externo")
    if ultimo.is_symlink():
        raise ErrorConfiguracion("Enlace simbólico no permitido en escaneo")
    meta = leer_json(ultimo / "metadata.json", 4 * 1024 * 1024)
    if not isinstance(meta, dict) or meta.get("repo") != repo:
        raise ErrorConfiguracion("Metadatos de escaneo inválidos")
    return ultimo


def importar(base: Path, repo: str, nombre: str, raw: bytes) -> dict:
    dir_escaneo = _escaneo(base, repo, nombre)
    if len(raw) > MAX_BYTES:
        raise SalidaIlegible("Privado OSS: resultado excede 50 MB")
    try:
        datos = json.loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise SalidaIlegible("Privado OSS: JSON inválido") from None
    limpio = sanear(datos)
    # Validar también el esquema consumido por el normalizador.
    normalizar(limpio, "")
    from .procesamiento import leer_carriles
    from dataclasses import asdict
    carriles = [c for c in leer_carriles(dir_escaneo) if c.nombre != "privado-oss"]
    # El ejecutor externo utiliza --skip-dependency-download.
    # No hay evidencia suficiente para afirmar cobertura completa.
    estado = "parcial"
    motivo = ("Privado externo: dependencias no descargadas; "
              "flujos truncados o sin ubicación" if limpio["truncado"] or limpio["sin_ubicacion"]
              else "Privado externo: cobertura de dependencias no verificada")
    carriles.append(ResultadoCarril("privado-oss", estado, motivo=motivo))
    escribir_json(dir_escaneo / "privado-oss.json", limpio)
    escribir_json(dir_escaneo / "resumen.json", {"carriles": [asdict(c) for c in carriles]})
    procesar_escaneo(dir_escaneo, OpcionesProceso(), instalacion_actual(), versionado=True)
    generar_consolidado(base)
    return {"repo": repo, "escaneo": nombre, "flujos": len(limpio["resultados"]), "estado": estado}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="omega privado", description="Integración de Privado OSS por stdin; sin Docker socket")
    p.add_argument("accion", choices=("ultimo", "importar"))
    p.add_argument("repo", help="nombre de repositorio dentro de /datos/informes")
    p.add_argument("escaneo", nargs="?", help="nombre del último escaneo (requerido en importar)")
    p.add_argument("--base", type=Path, default=Path(os.environ.get("SECOPS_INFORMES", "/datos/informes")))
    args = p.parse_args(argv)
    try:
        if args.accion == "ultimo":
            destino = _escaneo(args.base, args.repo)
            print(json.dumps({"repo": args.repo, "escaneo": destino.name}))
            return 0
        if not args.escaneo:
            p.error("importar requiere el nombre de escaneo")
        raw = sys.stdin.buffer.read(MAX_BYTES + 1)
        print(json.dumps(importar(args.base, args.repo, args.escaneo, raw), ensure_ascii=False))
        return 0
    except (ErrorConfiguracion, SalidaIlegible, OSError, ValueError) as error:
        # Los mensajes de errores no contienen contenido del JSON original.
        print(f"ERROR: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
