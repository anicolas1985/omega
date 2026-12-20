#!/usr/bin/env python3
"""Verifica que las imágenes por digest que fija el repositorio existen en el registro y que su visibilidad
coincide con ops/omega/visibilidad-imagenes.json.

Para cada imagen consulta el manifiesto en /v2/<espacio>/<paquete>/manifests/<digest> con el flujo estándar de
Bearer, primero sin credenciales y después con ellas, y la clasifica:

  publica        legible sin credenciales
  privada        legible solo con credenciales
  no_anonima     sin credenciales no se puede leer (con --sin-credenciales no se distingue privada de ausente)
  ausente        el registro responde 404 (MANIFEST_UNKNOWN)
  sin_permiso    las credenciales no alcanzan (401/403)
  inalcanzable   falla DNS, conexión o tiempo de espera

Las credenciales salen de --usuario y de la variable REGISTRY_PASSWORD (o GITHUB_TOKEN con GITHUB_ACTOR), o de
--token-stdin; nunca se aceptan como argumento visible y no se imprimen. Con --sin-credenciales solo se hace la
parte anónima.

Códigos de salida: 0 todo bien, 1 hay errores de contenido, 2 uso o configuración inválida.
"""
from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RAIZ))
from omega import config  # noqa: E402

_spec = importlib.util.spec_from_file_location("migrar_registro", RAIZ / "ops/omega/migrar_registro.py")
migrar = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(migrar)

VISIBILIDAD = RAIZ / "ops/omega/visibilidad-imagenes.json"
ACCEPT = ", ".join((
    "application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json"))
HOSTS_LOCALES = ("localhost", "127.0.0.1")
ESTADOS_BIEN_PRIVADOS = ("privada", "no_anonima")

ACCIONES = {
    "ausente": "copiá la imagen con ops/omega/migrar_registro.py copiar --aplicar (docs/MIGRAR_REGISTRO.md)",
    "sin_permiso": "enlazá el paquete al repositorio o dale acceso de Actions al repositorio "
                   "(Package settings -> Manage Actions access)",
    "inalcanzable": "revisá el nombre del registro, la red y el DNS desde donde corre la verificación",
    "exposicion": "cambiá la visibilidad del paquete a privada en GitHub",
    "no_publica": "cambiá la visibilidad en GitHub o actualizá ops/omega/visibilidad-imagenes.json",
}


class ErrorUso(Exception):
    """Configuración o argumentos inválidos (código de salida 2)."""


class Registro:
    """Cliente mínimo de la API de distribución (solo lectura de manifiestos)."""

    def __init__(self, registro: str, inseguro: bool = False, timeout: float = 10.0, reintentos: int = 3,
                 espera: float = 0.5):
        self.host, _, self.espacio = registro.partition("/")
        solo_host = self.host.rsplit(":", 1)[0] if re.search(r":\d+$", self.host) else self.host
        if inseguro and solo_host not in HOSTS_LOCALES:
            raise ErrorUso("--inseguro solo se admite con localhost o 127.0.0.1")
        self.esquema = "http" if inseguro else "https"
        self.inseguro, self.timeout, self.reintentos, self.espera = inseguro, timeout, reintentos, espera

    def _pedir(self, url: str, cabeceras: dict[str, str]):
        """GET con reintentos acotados ante errores de red o 5xx. Devuelve (estado, cabeceras, cuerpo) o (None, ...)."""
        ultimo = ""
        for intento in range(self.reintentos):
            peticion = urllib.request.Request(url, headers=cabeceras, method="GET")
            try:
                with urllib.request.urlopen(peticion, timeout=self.timeout) as respuesta:
                    return respuesta.status, respuesta.headers, respuesta.read(1_000_000)
            except urllib.error.HTTPError as error:
                if error.code < 500:
                    return error.code, error.headers, error.read(100_000)
                ultimo = f"HTTP {error.code}"
            except (urllib.error.URLError, OSError, TimeoutError) as error:
                ultimo = str(getattr(error, "reason", error))
            if intento + 1 < self.reintentos:
                time.sleep(self.espera)
        return None, None, ultimo

    def _token(self, desafio: str, repo: str, credenciales):
        """Resuelve un desafío Bearer y devuelve el token, o None si el servicio de tokens lo niega."""
        parametros = dict(re.findall(r'(\w+)="([^"]*)"', desafio))
        reino = parametros.get("realm", "")
        analizado = urllib.parse.urlparse(reino)
        if analizado.scheme != "https" and not (self.inseguro and analizado.scheme == "http"):
            return None
        consulta = {"scope": parametros.get("scope") or f"repository:{repo}:pull"}
        if parametros.get("service"):
            consulta["service"] = parametros["service"]
        cabeceras = {}
        if credenciales:
            usuario, clave = credenciales
            cabeceras["Authorization"] = "Basic " + base64.b64encode(f"{usuario}:{clave}".encode()).decode()
        separador = "&" if analizado.query else "?"
        estado, _, cuerpo = self._pedir(reino + separador + urllib.parse.urlencode(consulta), cabeceras)
        if estado != 200:
            return None
        try:
            datos = json.loads(cuerpo)
        except (ValueError, TypeError):
            return None
        return datos.get("token") or datos.get("access_token")

    def manifiesto(self, paquete: str, digest: str, credenciales=None) -> str:
        """Devuelve 'ok', 'ausente', 'denegado' o 'inalcanzable: <detalle>' para el manifiesto."""
        repo = f"{self.espacio}/{paquete}"
        url = f"{self.esquema}://{self.host}/v2/{repo}/manifests/{digest}"
        cabeceras = {"Accept": ACCEPT}
        estado, respuesta, cuerpo = self._pedir(url, cabeceras)
        if estado is None:
            return "inalcanzable: " + str(cuerpo)
        if estado == 401:
            desafio = respuesta.get("WWW-Authenticate", "")
            if desafio.lower().startswith("bearer"):
                token = self._token(desafio, repo, credenciales)
                if token is None:
                    return "denegado"
                cabeceras["Authorization"] = "Bearer " + token
            elif credenciales and desafio.lower().startswith("basic"):
                cabeceras["Authorization"] = "Basic " + base64.b64encode(
                    f"{credenciales[0]}:{credenciales[1]}".encode()).decode()
            else:
                return "denegado"
            estado, respuesta, cuerpo = self._pedir(url, cabeceras)
            if estado is None:
                return "inalcanzable: " + str(cuerpo)
        if estado == 200:
            return "ok"
        if estado == 404:
            return "ausente"
        return "denegado"


def clasificar(cliente: Registro, paquete: str, digest: str, credenciales) -> tuple[str, str]:
    """(estado, detalle) de una imagen. Ver la descripción del módulo para los estados."""
    anonimo = cliente.manifiesto(paquete, digest)
    if anonimo.startswith("inalcanzable"):
        return "inalcanzable", anonimo.partition(": ")[2]
    if anonimo == "ok":
        return "publica", ""
    if not credenciales:
        return ("ausente", "") if anonimo == "ausente" else ("no_anonima", "")
    con = cliente.manifiesto(paquete, digest, credenciales)
    if con.startswith("inalcanzable"):
        return "inalcanzable", con.partition(": ")[2]
    if con == "ok":
        return "privada", ""
    return ("ausente", "") if con == "ausente" else ("sin_permiso", "")


def descubrir(raiz: Path, registro: str, base: str | None = None) -> dict[str, str]:
    """Imágenes por digest propias: {paquete: digest}, con el placeholder, el registro destino o el real de los manifiestos."""
    prefijos = set(migrar.prefijos_encontrados(raiz)) | {registro}
    encontradas: dict[str, str] = {}  # {"paquete@digest": digest}
    for prefijo in sorted(prefijos):
        try:
            referencias = migrar.referencias(raiz, prefijo)
        except migrar.ErrorMigracion:
            continue
        for paquete in referencias:
            encontradas[paquete] = paquete.split("@")[1]
    if not encontradas:
        raise ErrorUso("No hay imágenes por digest en el repositorio para verificar")
    if base:
        paquete = migrar.normalizar_base(base, registro)
        encontradas[paquete] = paquete.split("@")[1]
    return encontradas


def cargar_visibilidad(ruta: Path = VISIBILIDAD) -> tuple[str, dict]:
    datos = json.loads(ruta.read_text())
    por_defecto = datos.get("por_defecto", "privada")
    if por_defecto not in ("privada", "publica"):
        raise ErrorUso("visibilidad-imagenes.json: por_defecto debe ser privada o publica")
    return por_defecto, datos.get("imagenes", {})


def evaluar(estado: str, declarada: str) -> tuple[bool, str]:
    """(correcto, clave de acción) al comparar lo observado con lo declarado."""
    if estado in ("inalcanzable", "ausente", "sin_permiso"):
        return False, estado
    if declarada == "privada":
        return (False, "exposicion") if estado == "publica" else (True, "")
    return (True, "") if estado == "publica" else (False, "no_publica")


def verificar(cliente: Registro, imagenes: dict[str, str], credenciales, ruta_visibilidad: Path = VISIBILIDAD):
    por_defecto, tabla = cargar_visibilidad(ruta_visibilidad)
    filas, inalcanzable = [], ""
    for referencia in sorted(imagenes):
        paquete, digest = referencia.split("@")
        declarada = tabla.get(paquete, {}).get("visibilidad", por_defecto)
        if inalcanzable:  # el registro no responde: no se reintenta imagen por imagen
            estado, detalle = "inalcanzable", inalcanzable
        else:
            estado, detalle = clasificar(cliente, paquete, digest, credenciales)
            inalcanzable = detalle if estado == "inalcanzable" else ""
        bien, accion = evaluar(estado, declarada)
        filas.append({"paquete": paquete, "digest": digest, "declarada": declarada, "estado": estado,
                      "ok": bien, "accion": ACCIONES.get(accion, ""), "detalle": detalle})
    return filas


def imprimir(filas, registro: str, como_json: bool) -> None:
    if como_json:
        print(json.dumps({"registro": registro, "imagenes": filas}, ensure_ascii=False, indent=2))
        return
    print(f"Registro: {registro}")
    for f in filas:
        print(f"{'OK   ' if f['ok'] else 'ERROR'} {f['paquete']}@{f['digest'][:19]} declarada={f['declarada']} "
              f"observada={f['estado']}" + (f" ({f['detalle']})" if f["detalle"] else ""))
        if not f["ok"]:
            print("      ->", f["accion"])


def resumen(filas, registro: str) -> None:
    ruta = os.getenv("GITHUB_STEP_SUMMARY")
    if not ruta:
        return
    lineas = [f"### Verificación del registro `{registro}`", "",
              "| Paquete | Digest | Declarada | Observada | Estado |", "|---|---|---|---|---|"]
    for f in filas:
        lineas.append(f"| {f['paquete']} | `{f['digest'][7:19]}` | {f['declarada']} | {f['estado']} | "
                      f"{'OK' if f['ok'] else 'ERROR'} |")
    with open(ruta, "a") as salida:
        salida.write("\n".join(lineas) + "\n")


def credenciales_de(args) -> tuple[str, str] | None:
    if args.sin_credenciales:
        return None
    usuario = args.usuario or os.getenv("REGISTRY_USER") or os.getenv("GITHUB_ACTOR")
    clave = (sys.stdin.readline().strip() if args.token_stdin
             else os.getenv("REGISTRY_PASSWORD") or os.getenv("GITHUB_TOKEN"))
    if usuario and clave:
        return usuario, clave
    if usuario or clave:
        raise ErrorUso("Credenciales incompletas: hacen falta usuario y token (o usá --sin-credenciales)")
    return None


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--registro", default=os.getenv("OMEGA_REGISTRY") or config.REGISTRY,
                   help="host y espacio de nombres (por defecto OMEGA_REGISTRY)")
    p.add_argument("--raiz", type=Path, default=RAIZ, help="raíz del repositorio")
    p.add_argument("--usuario", help="usuario del registro (o REGISTRY_USER / GITHUB_ACTOR)")
    p.add_argument("--token-stdin", action="store_true", help="leer el token de la entrada estándar")
    p.add_argument("--sin-credenciales", action="store_true", help="omitir la parte autenticada")
    p.add_argument("--base", help="digest (sha256:...) de la base omega:1.5.6, que no figura en el repositorio")
    p.add_argument("--json", action="store_true", help="salida en JSON")
    p.add_argument("--inseguro", action="store_true", help="HTTP sin TLS; solo para localhost y pruebas")
    p.add_argument("--visibilidad", type=Path, default=VISIBILIDAD, help=argparse.SUPPRESS)
    p.add_argument("--timeout", type=float, default=10.0, help=argparse.SUPPRESS)
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    try:
        if not config._FORMATO_REGISTRY.fullmatch(args.registro) or args.registro == config.DEFAULT_REGISTRY:
            raise ErrorUso(f"Registro inválido o sin definir: {args.registro!r}. Pasá --registro u OMEGA_REGISTRY "
                           "con host y espacio de nombres en minúsculas, sin esquema, por ejemplo ghcr.io/mi-organizacion")
        credenciales = credenciales_de(args)
        base = args.base
        imagenes = descubrir(args.raiz, args.registro, base)
        cliente = Registro(args.registro, inseguro=args.inseguro, timeout=args.timeout)
        filas = verificar(cliente, imagenes, credenciales, args.visibilidad)
    except (ErrorUso, migrar.ErrorMigracion, OSError, ValueError) as error:
        print("ERROR:", error, file=sys.stderr)
        return 2
    imprimir(filas, args.registro, args.json)
    resumen(filas, args.registro)
    return 0 if all(f["ok"] for f in filas) else 1


if __name__ == "__main__":
    sys.exit(main())
