#!/usr/bin/env python3
"""Migra las imágenes de OMEGA de un registro a otro sin cambiar sus digests.

Subcomandos (docs/MIGRAR_REGISTRO.md explica el orden completo):

  copiar      Lee las imágenes por digest que fija el repositorio (omega/engines.py, omega/engine_lock.json,
              omega/extended_lock.json, infra/k8s/omega-system/deployment.yaml y, si se pasa --base, la base
              histórica omega:1.5.6), las copia con crane o skopeo y comprueba que el digest en el destino sea
              idéntico al del origen. Sin --aplicar solo muestra el plan y no toca la red.
  reescribir  Cambia el prefijo del registro real en los manifiestos versionados que lo fijan (deployment del
              backend, kustomization corporativa y políticas de admisión). Sin --aplicar solo informa.

omega/config.py, omega/engines.py y los locks llevan el placeholder config.DEFAULT_REGISTRY, que
config.registro_imagen() relocaliza en tiempo de ejecución al registro real (OMEGA_REGISTRY). Por eso `copiar`
lee esas imágenes (el origen físico es --origen) y `reescribir` no toca el placeholder. El overlay de desa se
regenera con ops/desa/generar-overlay-desa.py después de reescribir.

Los registros se escriben como en OMEGA_REGISTRY: host y espacio de nombres, en minúsculas, sin esquema.
La autenticación es la de la herramienta (crane auth login / docker login, skopeo login); este script no
recibe ni guarda credenciales.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RAIZ))
from omega import config  # noqa: E402

DIGEST = r"sha256:[0-9a-f]{64}"
# Archivos donde el repositorio fija referencias por digest o el registro (relativos a la raíz).
ARCHIVOS_REFERENCIAS = ("omega/engines.py", "omega/engine_lock.json", "omega/extended_lock.json",
                        "infra/k8s/omega-system/deployment.yaml")
# Solo los manifiestos con el registro real fijo; el placeholder de config.py, engines.py y los locks no se reescribe.
ARCHIVOS_REESCRIBIR = (
    "infra/k8s/omega-system/deployment.yaml", "infra/overlays/corporativo/kustomization.yaml",
    "infra/k8s/omega-exec/job-admission.yaml", "infra/k8s/omega-exec/bases-admission.yaml",
    "ops/cosign/omega-propias.yaml")
AUTENTICACION = re.compile(r"unauthorized|denied|forbidden|\b40[13]\b|authentication required|requested access", re.I)


class ErrorMigracion(Exception):
    """Falla con un mensaje pensado para quien ejecuta el script."""


def validar_registro(valor: str) -> str:
    if not config._FORMATO_REGISTRY.fullmatch(valor):
        raise ErrorMigracion(f"Registro inválido: {valor!r}. Debe ser host y espacio de nombres en minúsculas, "
                             "sin esquema ni barra final, por ejemplo ghcr.io/mi-organizacion")
    return valor


def referencias(raiz: Path, origen: str) -> dict[str, str]:
    """Imágenes por digest del origen que fija el repositorio: {nombre del paquete: digest}."""
    # Los archivos con placeholder (engines.py, locks) apuntan físicamente al registro vigente: el origen.
    prefijo = "(?:" + re.escape(origen) + "|" + re.escape(config.DEFAULT_REGISTRY) + ")"
    patron = re.compile(prefijo + r"/(omega-(?:v2-)?[a-z0-9-]+)@(" + DIGEST + ")")
    encontradas: dict[tuple[str, str], str] = {}
    for relativo in ARCHIVOS_REFERENCIAS:
        archivo = raiz / relativo
        if not archivo.is_file():
            raise ErrorMigracion(f"Falta {relativo}")
        for nombre, digest in patron.findall(archivo.read_text()):
            encontradas[(nombre, digest)] = relativo
    if not encontradas:
        raise ErrorMigracion(f"No hay imágenes de {origen} en los archivos del repositorio; "
                             "revisá --origen (debe ser el registro vigente)")
    # Un mismo paquete con dos digests es válido (motores y backend de distinta versión); se copian todos.
    return {f"{nombre}@{digest}": relativo for (nombre, digest), relativo in sorted(encontradas.items())}


def prefijos_encontrados(raiz: Path) -> set[str]:
    """Registros reales con los que aparecen las imágenes propias (`omega-*`, `omega-v2-*`) por digest en el repositorio.

    Ignora el placeholder config.DEFAULT_REGISTRY, que no es un registro sino el valor que se relocaliza en runtime."""
    patron = re.compile(r"([a-z0-9][a-z0-9.:/_-]*)/omega-(?:v2-)?[a-z0-9-]+@" + DIGEST)
    encontrados: set[str] = set()
    for relativo in ARCHIVOS_REFERENCIAS:
        encontrados.update(patron.findall((raiz / relativo).read_text()))
    encontrados.discard(config.DEFAULT_REGISTRY)
    return encontrados


def normalizar_base(valor: str, origen: str) -> str:
    """`sha256:...` o `<origen>/omega@sha256:...` -> `omega@sha256:...`."""
    if re.fullmatch(DIGEST, valor):
        return "omega@" + valor
    coincide = re.fullmatch(re.escape(origen) + r"/(omega@" + DIGEST + ")", valor)
    if not coincide:
        raise ErrorMigracion("--base debe ser un digest sha256 o <origen>/omega@sha256:<digest>")
    return coincide.group(1)


class Herramienta:
    """Operaciones de registro con crane o skopeo. Ambas copian el manifiesto tal cual (digest idéntico)."""

    def __init__(self, nombre: str, ejecutar=subprocess.run):
        if nombre not in ("crane", "skopeo"):
            raise ErrorMigracion("Herramienta no soportada: " + nombre)
        self.nombre, self._ejecutar = nombre, ejecutar

    def _correr(self, argumentos: list[str], texto: bool = True):
        resultado = self._ejecutar([self.nombre, *argumentos], capture_output=True, text=texto)
        if resultado.returncode != 0:
            detalle = resultado.stderr if texto else resultado.stderr.decode("utf-8", "replace")
            if AUTENTICACION.search(detalle):
                raise ErrorMigracion(
                    f"Sin autenticación o sin permisos ({self.nombre}). Iniciá sesión en el registro de origen y en "
                    "el de destino antes de aplicar: crane auth login HOST -u USUARIO --password-stdin "
                    "(o skopeo login HOST). El destino necesita permiso de escritura.\n" + detalle.strip())
            raise ErrorMigracion(f"{self.nombre} {argumentos[0]} falló: {detalle.strip()}")
        return resultado.stdout

    def digest(self, ref: str) -> str:
        if self.nombre == "crane":
            valor = self._correr(["digest", ref]).strip()
        else:
            crudo = self._correr(["inspect", "--raw", "docker://" + ref], texto=False)
            valor = "sha256:" + hashlib.sha256(crudo if isinstance(crudo, bytes) else crudo.encode()).hexdigest()
        if not re.fullmatch(DIGEST, valor):
            raise ErrorMigracion(f"{self.nombre} devolvió un digest inválido para {ref}: {valor!r}")
        return valor

    def copiar(self, origen: str, destino: str) -> None:
        if self.nombre == "crane":
            self._correr(["copy", origen, destino])
        else:
            self._correr(["copy", "--all", "--preserve-digests", "docker://" + origen, "docker://" + destino])


def copiar_imagen(herramienta: Herramienta, origen: str, destino: str, paquete: str) -> str:
    """Copia `paquete` (`nombre@digest`) y falla si el digest del destino no es el del origen."""
    nombre, digest = paquete.split("@")
    ref_origen = f"{origen}/{paquete}"
    try:  # ya está en el destino (p. ej. los motores que se reconstruyen en GHCR): no se copia
        if herramienta.digest(f"{destino}/{paquete}") == digest:
            return f"{destino}/{paquete} (ya estaba)"
    except ErrorMigracion:
        pass
    if herramienta.digest(ref_origen) != digest:
        raise ErrorMigracion(f"El origen devuelve otro digest para {ref_origen}")
    # Se escribe con una etiqueta (skopeo no admite digest como destino); el digest se comprueba después.
    etiqueta = f"{destino}/{nombre}:migrado-{digest[7:19]}"
    herramienta.copiar(ref_origen, etiqueta)
    for ref in (etiqueta, f"{destino}/{paquete}"):
        obtenido = herramienta.digest(ref)
        if obtenido != digest:
            raise ErrorMigracion(f"Digest distinto en el destino para {ref}: esperado {digest}, obtenido {obtenido}")
    return f"{destino}/{paquete}"


ETIQUETA_BASE = "1.5.6"


def etiquetar_base(herramienta: Herramienta, destino: str, paquete: str) -> str:
    """Crea `<destino>/omega:1.5.6` con el mismo digest (el job `registro` la exige) y lo verifica."""
    nombre, digest = paquete.split("@")
    por_digest, etiqueta = f"{destino}/{paquete}", f"{destino}/{nombre}:{ETIQUETA_BASE}"
    herramienta.copiar(por_digest, etiqueta)
    obtenido = herramienta.digest(etiqueta)
    if obtenido != digest:
        raise ErrorMigracion(f"Digest distinto en el destino para {etiqueta}: esperado {digest}, obtenido {obtenido}")
    return etiqueta


def comando_copiar(args) -> int:
    origen, destino = validar_registro(args.origen), validar_registro(args.destino)
    if origen == destino:
        raise ErrorMigracion("El origen y el destino son el mismo registro")
    otros = prefijos_encontrados(args.raiz) - {origen}
    if otros:
        raise ErrorMigracion("El repositorio también fija imágenes en otro registro: " + ", ".join(sorted(otros))
                             + ". Revisá --origen o corregí los archivos.")
    plan = list(referencias(args.raiz, origen))
    base = normalizar_base(args.base, origen) if args.base else None
    if base:
        plan.append(base)
    print(f"Origen:  {origen}\nDestino: {destino}\nImágenes por copiar: {len(plan)}")
    for paquete in plan:
        print(f"  {origen}/{paquete}\n    -> {destino}/{paquete}")
    if not args.aplicar:
        print("Simulación: no se copió nada. Agregá --aplicar para copiar y verificar los digests.")
        return 0
    herramienta = args.herramienta_obj or Herramienta(elegir_herramienta(args.herramienta))
    for paquete in plan:
        print("Copiando", paquete, flush=True)
        print("  verificado:", copiar_imagen(herramienta, origen, destino, paquete))
        if paquete == base:
            print("  etiqueta:", etiquetar_base(herramienta, destino, paquete))
    print(f"Listo: {len(plan)} imagen(es) con digest idéntico en {destino}.")
    return 0


def comando_listar(args) -> int:
    origen = validar_registro(args.origen)
    for paquete in referencias(args.raiz, origen):
        print(f"{origen}/{paquete}")
    return 0


def elegir_herramienta(preferida: str) -> str:
    candidatas = ("crane", "skopeo") if preferida == "auto" else (preferida,)
    for nombre in candidatas:
        if shutil.which(nombre):
            return nombre
    raise ErrorMigracion("No se encontró " + " ni ".join(candidatas)
                         + " en el PATH. Instalá crane (go-containerregistry) o skopeo.")


def comando_reescribir(args) -> int:
    origen, destino = validar_registro(args.origen), validar_registro(args.destino)
    if origen == destino:
        raise ErrorMigracion("El origen y el destino son el mismo registro")
    patron = re.compile(re.escape(origen) + r"(?![A-Za-z0-9._-])")
    total = 0
    for relativo in ARCHIVOS_REESCRIBIR:
        archivo = args.raiz / relativo
        texto = archivo.read_text()
        cantidad = len(patron.findall(texto))
        if cantidad:
            total += cantidad
            print(f"{relativo}: {cantidad}")
            if args.aplicar:
                archivo.write_text(patron.sub(lambda _: destino, texto))
    if not total:
        raise ErrorMigracion(f"No se encontró {origen} en los archivos esperados")
    print(f"{origen} -> {destino}: {total} aparición(es)" + ("" if args.aplicar else " (simulación; usá --aplicar)"))
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--raiz", type=Path, default=RAIZ, help=argparse.SUPPRESS)
    sub = p.add_subparsers(dest="comando", required=True)
    for nombre, funcion in (("copiar", comando_copiar), ("reescribir", comando_reescribir)):
        s = sub.add_parser(nombre)
        s.add_argument("--origen", default=config.DEFAULT_REGISTRY, help="registro vigente (por defecto, el de config.py)")
        s.add_argument("--destino", required=True, help="registro nuevo, p. ej. ghcr.io/mi-organizacion")
        s.add_argument("--aplicar", action="store_true", help="ejecutar; sin esto solo se muestra el plan")
        if nombre == "copiar":
            s.add_argument("--base", help="digest (sha256:...) de la base omega:1.5.6 del origen; no figura en el repositorio")
            s.add_argument("--herramienta", choices=("auto", "crane", "skopeo"), default="auto")
        s.set_defaults(funcion=funcion, herramienta_obj=None)
    s = sub.add_parser("listar", help="imprime las imágenes por digest que fija el repositorio, con el registro dado")
    s.add_argument("--origen", default=config.DEFAULT_REGISTRY)
    s.set_defaults(funcion=comando_listar)
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.funcion(args)
    except ErrorMigracion as error:
        print("ERROR:", error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
