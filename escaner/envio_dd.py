"""Envío a DefectDojo (reimport-scan) del paquete que deja cada escaneo en defectdojo/.

Corre dentro del contenedor `enviar`, el único que recibe el token. El token llega por
la entrada estándar: no pasa por variables de entorno, argumentos ni archivos.

Variables:
  DD_URL               URL de DefectDojo, sin barra final (obligatoria)
  DD_TIPO_PRODUCTO     tipo de producto (por defecto, el del paquete: "SecOps Repos")
  DD_ENGAGEMENT        engagement (por defecto, el del paquete: "SecOps-AAAA-MM")
  DD_PREFIJO_PRODUCTO  texto que se antepone al nombre del producto (para pruebas)
  DD_CA_BUNDLE         CA propia de DefectDojo, si usa un certificado interno
  DD_DRY_RUN=1         muestra qué enviaría, sin enviar ni pedir token
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import ssl
import sys
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path

RUTA_REIMPORT = "/api/v2/reimport-scan/"
RUTA_PERFIL = "/api/v2/user_profile/"
TIMEOUT = 120
LIMITE_RESPUESTA = 400
DEFECTO = re.compile(r'^: "\$\{([A-Z_]+):=(.*)\}"$')


@dataclass(frozen=True)
class Paquete:
    carpeta: Path
    variables: dict[str, str]
    archivo: Path
    cantidad: int


def leer_variables(texto: str, entorno: dict[str, str]) -> dict[str, str]:
    """Interpreta importar.env sin ejecutarlo: `: "${X:=valor}"` es un valor por defecto y X=... uno fijo."""
    variables: dict[str, str] = {}
    for linea in texto.splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#"):
            continue
        por_defecto = DEFECTO.match(linea)
        if por_defecto:
            nombre, defecto = por_defecto.groups()
            variables[nombre] = entorno.get(nombre) or defecto
            continue
        nombre, _, valor = linea.partition("=")
        partes = shlex.split(valor) if valor else []
        variables[nombre] = partes[0] if partes else ""
    return variables


def cargar_paquete(carpeta: Path, entorno: dict[str, str]) -> Paquete:
    dd = carpeta / "defectdojo"
    variables = leer_variables((dd / "importar.env").read_text(), entorno)
    archivo = dd / variables.get("DD_ARCHIVO", "hallazgos_dd.json")
    cantidad = len(json.loads(archivo.read_text()).get("findings", []))
    return Paquete(carpeta, variables, archivo, cantidad)


def escaneos_a_enviar(base: Path) -> list[Path]:
    """El último escaneo de cada repo (según ultimo.txt)."""
    carpetas = []
    for repo in sorted(p for p in base.iterdir() if p.is_dir()):
        ultimo = repo / "ultimo.txt"
        if ultimo.is_file():
            carpetas.append(repo / ultimo.read_text().strip())
    return carpetas


def campos(paquete: Paquete, prefijo: str) -> list[tuple[str, str]]:
    v = paquete.variables
    commit = v.get("DD_COMMIT", "")
    lista = [
        ("scan_type", v.get("DD_TIPO_ESCANEO", "Generic Findings Import")),
        ("product_type_name", v.get("DD_TIPO_PRODUCTO", "SecOps Repos")),
        ("product_name", prefijo + v.get("DD_PRODUCTO", "")),
        ("engagement_name", v.get("DD_ENGAGEMENT", "")),
        ("test_title", v.get("DD_TEST_TITULO", "")),
        ("auto_create_context", "true"),
        ("deduplication_on_engagement", "true"),
        ("close_old_findings", v.get("DD_CERRAR_ANTERIORES", "false")),
        ("close_old_findings_product_scope", "false"),
        ("minimum_severity", "Info"),
        ("active", "true"),
        ("verified", "false"),
    ]
    if commit:
        lista += [("commit_hash", commit), ("version", commit[:7])]
    if v.get("DD_RAMA"):
        lista.append(("branch_tag", v["DD_RAMA"]))
    return lista


def armar_multipart(lista: list[tuple[str, str]], archivo: Path) -> tuple[bytes, str]:
    limite = f"omega-{uuid.uuid4().hex}"
    partes = []
    for nombre, valor in lista:
        partes.append(f'--{limite}\r\nContent-Disposition: form-data; name="{nombre}"\r\n\r\n{valor}\r\n'.encode())
    partes.append(f'--{limite}\r\nContent-Disposition: form-data; name="file"; filename="{archivo.name}"\r\n'
                  f"Content-Type: application/json\r\n\r\n".encode())
    partes.append(archivo.read_bytes())
    partes.append(f"\r\n--{limite}--\r\n".encode())
    return b"".join(partes), f"multipart/form-data; boundary={limite}"


def contexto_tls(ca: str) -> ssl.SSLContext:
    contexto = ssl.create_default_context()
    if ca:
        contexto.load_verify_locations(ca)
    return contexto


def pedir(url: str, token: str, contexto: ssl.SSLContext, cuerpo: bytes | None = None,
          tipo: str | None = None) -> tuple[int, str]:
    pedido = urllib.request.Request(url, data=cuerpo, method="POST" if cuerpo is not None else "GET")
    pedido.add_header("Authorization", f"Token {token}")
    pedido.add_header("Accept", "application/json")
    if tipo:
        pedido.add_header("Content-Type", tipo)
    try:
        with urllib.request.urlopen(pedido, timeout=TIMEOUT, context=contexto) as respuesta:
            return respuesta.status, respuesta.read(LIMITE_RESPUESTA).decode(errors="replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(LIMITE_RESPUESTA).decode(errors="replace")


def leer_token(flujo) -> str:
    token = flujo.readline().strip()
    if not token:
        raise SystemExit("ERROR: no llegó el token de DefectDojo.")
    return token


def probar(url: str, token: str, contexto: ssl.SSLContext) -> int:
    try:
        codigo, cuerpo = pedir(url + RUTA_PERFIL, token, contexto)
    except (urllib.error.URLError, OSError) as error:
        print(f"FALLÓ: no se pudo conectar con {url}: {error}")
        return 1
    if codigo != 200:
        print(f"FALLÓ (HTTP {codigo}): {cuerpo}")
        return 1
    try:
        usuario = json.loads(cuerpo).get("user", {}).get("username", "?")
    except (ValueError, AttributeError):
        usuario = "?"
    print(f"Conexión OK con {url} (usuario {usuario})")
    return 0


def enviar_uno(dir_escaneo: Path, url: str, token: str, contexto: ssl.SSLContext, entorno: dict[str, str],
               simulacro: bool) -> bool:
    try:
        paquete = cargar_paquete(dir_escaneo, entorno)
    except (OSError, ValueError) as error:
        print(f"  [omitido] {dir_escaneo.name}: no tiene un paquete defectdojo/ legible ({error})")
        return False
    lista = campos(paquete, entorno.get("DD_PREFIJO_PRODUCTO", ""))
    datos = dict(lista)
    print(f"  -> {datos['product_type_name']} / {datos['product_name']} / {datos['engagement_name']}: "
          f"{paquete.cantidad} hallazgos, cerrar anteriores={datos['close_old_findings']}")
    if simulacro:
        print("     (simulacro: no se envía)")
        return True
    cuerpo, tipo = armar_multipart(lista, paquete.archivo)
    try:
        codigo, respuesta = pedir(url + RUTA_REIMPORT, token, contexto, cuerpo, tipo)
    except (urllib.error.URLError, OSError) as error:
        print(f"     FALLÓ: no se pudo conectar: {error}")
        return False
    if codigo in (200, 201):
        print(f"     OK (HTTP {codigo})")
        return True
    print(f"     FALLÓ (HTTP {codigo}): {respuesta}")
    return False


def main(argv: list[str] | None = None, entrada=sys.stdin) -> int:
    p = argparse.ArgumentParser(prog="enviar", description="Sube a DefectDojo el último escaneo de cada repo.")
    p.add_argument("carpeta", type=Path, nargs="?", default=Path(os.environ.get("SECOPS_INFORMES", "/informes")),
                   help="carpeta de informes (todos los repos) o de un escaneo puntual")
    p.add_argument("--token-stdin", action="store_true", help="lee el token de la primera línea de stdin")
    p.add_argument("--probar", action="store_true", help="solo prueba la conexión y el token")
    args = p.parse_args(argv)

    entorno = dict(os.environ)
    url = entorno.get("DD_URL", "").rstrip("/")
    if not url.startswith("https://"):
        print("ERROR: DD_URL debe empezar con https:// (por ejemplo https://defectdojo.tuempresa.com)", file=sys.stderr)
        return 2
    simulacro = entorno.get("DD_DRY_RUN") == "1"
    if simulacro:
        token = ""
    else:
        token = leer_token(entrada) if args.token_stdin else entorno.get("DD_TOKEN", "")
        if not token:
            print("ERROR: falta el token (usá --token-stdin).", file=sys.stderr)
            return 2
    contexto = contexto_tls(entorno.get("DD_CA_BUNDLE", ""))

    if args.probar:
        if simulacro:
            print("Simulacro: no se prueba la conexión.")
            return 0
        return probar(url, token, contexto)

    carpetas = [args.carpeta] if (args.carpeta / "defectdojo").is_dir() else escaneos_a_enviar(args.carpeta)
    if not carpetas:
        print(f"No hay escaneos para enviar en {args.carpeta}.")
        return 1
    resultados = [enviar_uno(c, url, token, contexto, entorno, simulacro) for c in carpetas]
    return 0 if all(resultados) else 1


if __name__ == "__main__":
    raise SystemExit(main())
