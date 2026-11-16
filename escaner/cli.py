from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .carriles import FRAMEWORKS_CHECKOV, interpretar_grupos
from .config import ConfigEscaneo, instalacion_actual
from .errores import ErrorConfiguracion, ErrorEscaner
from .modelo import PRIORIDADES
from .pipeline import escanear_repo
from .procesamiento import OpcionesProceso, ResumenProceso, generar_consolidado, generar_diagramas, procesar_escaneo

SALIDA_OK = 0
SALIDA_ERROR = 2
SALIDA_INTERRUMPIDO = 130


def _ejecutar(funcion, *args) -> int:
    try:
        funcion(*args)
    except ErrorEscaner as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return SALIDA_ERROR
    except KeyboardInterrupt:
        print("\nInterrumpido.", file=sys.stderr)
        return SALIDA_INTERRUMPIDO
    return SALIDA_OK


def _imprimir_resumen(destino: Path, resumen: ResumenProceso) -> None:
    conteo = " · ".join(f"{p}: {resumen.conteo[p]}" for p in PRIORIDADES)
    print(f"\nNivel de riesgo: {resumen.nivel} — {resumen.total} hallazgo(s) ({conteo})")
    if resumen.incompleta:
        print("Cobertura INCOMPLETA: revisá resumen.json y logs/.")
    for aviso in resumen.avisos:
        print(f"AVISO: {aviso}")
    print(f"Informe: {destino / 'informe.html'}")


def parser_escaneo() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="scan.py", description="Escanea un repo ya descargado. No bloquea nada: solo informa.")
    p.add_argument("repo", type=Path, help="carpeta del repo")
    salida = p.add_mutually_exclusive_group(required=True)
    salida.add_argument("--out-base", type=Path, help="crea DIR/<repo>/<fecha>_<commit>/")
    salida.add_argument("--out", type=Path, help="carpeta de salida exacta, sin versionado")
    p.add_argument("--repo-name", help="nombre del repo en el informe (por defecto, el de la carpeta)")
    p.add_argument("--paralelo", type=int, default=4)
    p.add_argument("--timeout", type=int, default=1800, help="segundos por herramienta")
    p.add_argument("--latido", type=int, default=15, help="cada cuántos segundos mostrar lo que sigue corriendo (0 = nunca)")
    p.add_argument("-v", action="store_true", dest="verbose", help="salida en vivo de cada herramienta")
    p.add_argument("--no-resolver-lock", action="store_true")
    p.add_argument("--actualizar-bases", action="store_true")
    p.add_argument("--sin-kev", action="store_true")
    p.add_argument("--dd-severidad-por-prioridad", action="store_true")
    p.add_argument("--no-informe", action="store_true")
    p.add_argument("--no-diagramas", action="store_true")
    p.add_argument("--no-zip", action="store_true")
    p.add_argument("--keep-copy", action="store_true")
    p.add_argument("--carriles", default="todos",
                   help="grupos a correr, separados por coma: sbom, cbom, sca, sast, datos, flujo, iac, secretos, practicas, malicioso "
                        "(por defecto, todos)")
    p.add_argument("--marcos", default="todos",
                   help="marcos de Checkov para IaC, separados por coma (por defecto, todos los que apliquen): "
                        + ", ".join(FRAMEWORKS_CHECKOV))
    p.add_argument("--version", action="version", version=__version__)
    return p


def config_desde_args(args: argparse.Namespace) -> ConfigEscaneo:
    repo = args.repo.expanduser().resolve()
    return ConfigEscaneo(
        repo=repo, repo_name=args.repo_name or repo.name,
        out_base=args.out_base.expanduser().resolve() if args.out_base else None,
        out=args.out.expanduser().resolve() if args.out else None,
        paralelo=args.paralelo, timeout=args.timeout, latido=args.latido, verbose=args.verbose,
        resolver_lock=not args.no_resolver_lock, actualizar_bases=args.actualizar_bases, sin_kev=args.sin_kev,
        dd_severidad_por_prioridad=args.dd_severidad_por_prioridad, generar_informe=not args.no_informe,
        generar_diagramas=not args.no_diagramas, generar_zip=not args.no_zip, conservar_copia=args.keep_copy,
        grupos=_grupos(args.carriles), marcos=_marcos(args.marcos),
    )


def _marcos(texto: str) -> frozenset[str]:
    elegidos = {m.strip().lower() for m in texto.split(",") if m.strip()}
    if not elegidos or elegidos == {"todos"}:
        return frozenset(FRAMEWORKS_CHECKOV)
    desconocidos = elegidos - set(FRAMEWORKS_CHECKOV)
    if desconocidos:
        raise ErrorConfiguracion(f"marco(s) de Checkov desconocido(s): {', '.join(sorted(desconocidos))} "
                                 f"(válidos: {', '.join(FRAMEWORKS_CHECKOV)})")
    return frozenset(elegidos)


def _grupos(texto: str) -> frozenset[str]:
    try:
        return interpretar_grupos(texto)
    except ValueError as error:
        raise ErrorConfiguracion(str(error)) from None


def main_escaneo(argv: list[str] | None = None) -> int:
    args = parser_escaneo().parse_args(argv)

    def correr() -> None:
        destino, resumen = escanear_repo(config_desde_args(args))
        _imprimir_resumen(destino, resumen)

    return _ejecutar(correr)


def main_informe(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="informe.py", description="Rehace el informe de un escaneo o el consolidado.")
    destino = p.add_mutually_exclusive_group(required=True)
    destino.add_argument("escaneo", nargs="?", type=Path, help="carpeta de un escaneo (informes/<repo>/<fecha>_<commit>)")
    destino.add_argument("--base", type=Path, help="carpeta de informes: rehace informe_global.html")
    p.add_argument("--sin-kev", action="store_true")
    p.add_argument("--dd-severidad-por-prioridad", action="store_true")
    p.add_argument("--no-diagramas", action="store_true")
    args = p.parse_args(argv)

    def correr() -> None:
        if args.base:
            print(f"Consolidado: {generar_consolidado(args.base.expanduser().resolve())}")
            return
        carpeta = args.escaneo.expanduser().resolve()
        versionado = (carpeta.parent / "ultimo.txt").is_file()
        opciones = OpcionesProceso(args.sin_kev, args.dd_severidad_por_prioridad, True, not args.no_diagramas)
        _imprimir_resumen(carpeta, procesar_escaneo(carpeta, opciones, instalacion_actual(), versionado))

    return _ejecutar(correr)


def main_diagramas(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="diagramas.py", description="Rehace diagramas.html de un escaneo.")
    p.add_argument("escaneo", type=Path)
    args = p.parse_args(argv)
    return _ejecutar(lambda: print(generar_diagramas(args.escaneo.expanduser().resolve(), instalacion_actual())))
