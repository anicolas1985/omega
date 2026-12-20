"""Cliente HTTP seguro para los pedidos normalizados del analizador (sección 6 de docs/curls-adhoc-diseno.md).

Nunca invoca el binario curl ni un shell. Cada salto (el pedido inicial y cada redirección) valida el esquema, que
el host esté declarado (por la prueba y, si se informa, también por la lista global) y la resolución DNS con
omega/destinos.py; el socket se abre contra la IP ya validada. Los mensajes de error no incluyen URL, cabeceras ni
valores del pedido.
"""
from __future__ import annotations

import base64
import http.client
import re
import ssl
import time
import zlib
from dataclasses import dataclass, field
from urllib.parse import quote, urljoin, urlsplit

from .. import destinos
from . import limites as L
from .enmascarado import cabecera_sensible

METODOS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
PROHIBIDAS = frozenset({"content-length", "transfer-encoding", "connection", "upgrade", "expect", "te",
                        "trailer"})
REDIRECCIONES = (301, 302, 303, 307, 308)
_RE_MARCA = re.compile(r"\$\{(?:SECRETO:)?[a-z][a-z0-9_]{0,31}\}")
_RE_NOMBRE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_ETIQUETA = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
_RE_HOST_CABECERA = re.compile(rf"(?i)^(?:(?:{_ETIQUETA}\.)*{_ETIQUETA}\.?|\[[0-9a-f:.]+\])(?::(\d{{1,5}}))?$")


class ErrorCliente(Exception):
    """El pedido no se pudo ejecutar. `codigo`: pedido_invalido, host_no_permitido, destino_prohibido, tls,
    tiempo, limite, red o politica (rechazo del gate OPA)."""

    def __init__(self, codigo: str, mensaje: str):
        super().__init__(mensaje)
        self.codigo = codigo
        self.mensaje = mensaje


@dataclass
class Respuesta:
    estado: int
    razon: str
    cabeceras: list
    cuerpo: bytes
    truncado: bool
    url_final: str
    redirecciones: list = field(default_factory=list)
    tiempo_ms: int = 0
    advertencias: list = field(default_factory=list)


def _contexto(inseguro: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if inseguro:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _declarado(host: str, puerto: int, lista) -> bool:
    for item in lista or ():
        item = item.strip().lower().rstrip(".")
        if item.count(":") == 1:
            nombre, _, p = item.partition(":")
            if nombre == host and p == str(puerto):
                return True
        elif item.strip("[]") == host:
            return True
    return False


def host_cabecera_permitido(valor: str, esquema: str, hosts_permitidos, hosts_globales=None) -> bool:
    """La cabecera Host solo puede nombrar un host declarado (sin puerto, se toma el del esquema).

    No cambia a dónde se conecta el cliente (eso sale de la URL); sirve para probar virtual hosts o un backend por IP."""
    valor = str(valor).strip()
    m = _RE_HOST_CABECERA.match(valor)
    if not m:
        return False
    nombre = valor[:m.start(1) - 1] if m.group(1) else valor
    nombre = nombre.lower().rstrip(".").strip("[]")
    puerto = int(m.group(1)) if m.group(1) else (443 if esquema == "https" else 80)
    if not 0 < puerto < 65536:
        return False
    return _declarado(nombre, puerto, hosts_permitidos) and \
        (hosts_globales is None or _declarado(nombre, puerto, hosts_globales))


def _acotar(valor, defecto, maximo) -> float:
    try:
        v = float(valor)
    except (TypeError, ValueError):
        return defecto
    return min(v, maximo) if v > 0 else defecto


def _sustituir(texto: str, sustituir) -> str:
    texto = sustituir(texto) if sustituir else texto
    m = _RE_MARCA.search(texto)
    if m:
        raise ErrorCliente("pedido_invalido", f"Hay una variable sin resolver en el pedido: {m.group(0)}")
    return texto


def _partes(url: str):
    try:
        partes = urlsplit(url)
        puerto = partes.port
    except ValueError:
        raise ErrorCliente("pedido_invalido", "La URL no es válida") from None
    if partes.scheme not in ("http", "https"):
        raise ErrorCliente("pedido_invalido", "Solo se admiten URL http y https")
    if not partes.hostname or "@" in partes.netloc:
        raise ErrorCliente("pedido_invalido", "La URL no tiene host o trae usuario y clave")
    host = partes.hostname.lower().rstrip(".")
    puerto = puerto or (443 if partes.scheme == "https" else 80)
    seguro = "/:@!$&'()*+,;=-._~%[]"
    objetivo = quote(partes.path or "/", safe=seguro) + ("?" + quote(partes.query, safe=seguro + "?")
                                                         if partes.query else "")
    return partes.scheme, host, puerto, objetivo


def _preparar(pedido: dict, sustituir):
    metodo = str(pedido.get("metodo") or "GET").upper()
    if metodo not in METODOS:
        raise ErrorCliente("pedido_invalido", "Método no admitido")
    url = pedido.get("url") or ""
    final = _sustituir(url, sustituir)
    if urlsplit(final).netloc != urlsplit(url).netloc:
        raise ErrorCliente("pedido_invalido", "Una variable no puede cambiar el host de la URL")
    cabeceras = []
    for nombre, valor in pedido.get("cabeceras") or []:
        bajo = str(nombre).lower()
        if bajo == "host" and ("${" in str(valor) or any(n.lower() == "host" for n, _ in cabeceras)):
            raise ErrorCliente("pedido_invalido", "La cabecera Host va una sola vez y sin variables")
        valor = _sustituir(str(valor), sustituir)
        if not _RE_NOMBRE.match(str(nombre)) or bajo in PROHIBIDAS or bajo.startswith("proxy-"):
            raise ErrorCliente("pedido_invalido", "Hay una cabecera no admitida")
        if any(c in valor for c in "\r\n") or any(ord(c) < 32 and c != "\t" for c in valor):
            raise ErrorCliente("pedido_invalido", "Una cabecera tiene saltos de línea o caracteres de control")
        cabeceras.append((str(nombre), valor))
    auth = pedido.get("auth_basica")
    if auth:
        credencial = _sustituir(f"{auth.get('usuario', '')}:{auth.get('clave', '')}", sustituir)
        if not any(n.lower() == "authorization" for n, _ in cabeceras):
            cabeceras.append(("Authorization", "Basic " + base64.b64encode(credencial.encode()).decode()))
    nombres = {n.lower() for n, _ in cabeceras}
    if "user-agent" not in nombres:
        cabeceras.append(("User-Agent", "omega-curls/1"))
    if "accept" not in nombres:
        cabeceras.append(("Accept", "*/*"))
    if len(cabeceras) > L.MAX_CABECERAS or sum(len(n) + len(v) + 4 for n, v in cabeceras) > L.MAX_CABECERAS_BYTES:
        raise ErrorCliente("limite", "Las cabeceras superan el límite")
    cuerpo = None
    if pedido.get("cuerpo"):
        cuerpo = _sustituir(pedido["cuerpo"].get("texto") or "", sustituir).encode("utf-8")
        if len(cuerpo) > L.MAX_CUERPO_ENVIADO:
            raise ErrorCliente("limite", "El cuerpo enviado supera el límite")
    return metodo, final, cabeceras, cuerpo


def _restante(limite: float) -> float:
    resto = limite - time.monotonic()
    if resto <= 0:
        raise ErrorCliente("tiempo", "Se agotó el tiempo máximo del paso")
    return resto


def _descomprimir(datos: bytes, codificacion: str):
    enc = codificacion.strip().lower()
    if enc in ("gzip", "x-gzip"):
        intentos = [16 + zlib.MAX_WBITS]
    elif enc == "deflate":
        intentos = [zlib.MAX_WBITS, -zlib.MAX_WBITS]
    else:
        return datos, False
    tope = L.MAX_CUERPO_RECIBIDO
    for ventana in intentos:
        obj = zlib.decompressobj(ventana)
        try:
            salida = obj.decompress(datos, tope + 1)
        except zlib.error:
            continue
        return salida[:tope], len(salida) > tope or bool(obj.unconsumed_tail)
    return datos, False


def _una_vez(esquema, host, puerto, objetivo, metodo, cabeceras, cuerpo, ctx, conexion_s, limite, comprimido):
    if esquema == "https":
        conn = destinos.ConexionSegura(host, puerto, timeout=min(conexion_s, _restante(limite)), context=ctx)
    else:
        conn = destinos.ConexionSeguraHTTP(host, puerto, timeout=min(conexion_s, _restante(limite)))
    try:
        conn.connect()
        sock = conn.sock
        sock.settimeout(_restante(limite))
        conn.putrequest(metodo, objetivo, skip_host=any(n.lower() == "host" for n, _ in cabeceras),
                        skip_accept_encoding=True)
        for nombre, valor in cabeceras:
            conn.putheader(nombre, valor)
        conn.putheader("Connection", "close")
        if cuerpo is not None or metodo in ("POST", "PUT", "PATCH"):
            conn.putheader("Content-Length", str(len(cuerpo or b"")))
        conn.endheaders(cuerpo)
        resp = conn.getresponse()
        cabs = [(k, v) for k, v in resp.getheaders()]
        if sum(len(k) + len(v) + 4 for k, v in cabs) > L.MAX_CABECERAS_RECIBIDAS:
            raise ErrorCliente("limite", "Las cabeceras recibidas superan el límite")
        datos, truncado = bytearray(), False
        while metodo != "HEAD" and not resp.isclosed():
            sock.settimeout(_restante(limite))
            trozo = resp.read(min(65536, L.MAX_CUERPO_RECIBIDO + 1 - len(datos)))
            if not trozo:
                break
            datos += trozo
            if len(datos) > L.MAX_CUERPO_RECIBIDO:
                truncado = True
                del datos[L.MAX_CUERPO_RECIBIDO:]
                break
        datos = bytes(datos)
        if comprimido and datos:
            codificacion = next((v for k, v in cabs if k.lower() == "content-encoding"), "")
            datos, mas = _descomprimir(datos, codificacion)
            truncado = truncado or mas
        return resp.status, resp.reason, cabs, datos, truncado
    except ErrorCliente:
        raise
    except destinos.DestinoProhibido as exc:
        raise ErrorCliente("destino_prohibido", str(exc)) from None
    except TimeoutError:
        raise ErrorCliente("tiempo", "Se agotó el tiempo máximo del paso") from None
    except ssl.SSLCertVerificationError:
        raise ErrorCliente("tls", "No se pudo verificar el certificado del servidor") from None
    except ssl.SSLError:
        raise ErrorCliente("tls", "Falló el acuerdo TLS con el servidor") from None
    except (OSError, http.client.HTTPException):
        raise ErrorCliente("red", "No se pudo completar el pedido al destino") from None
    finally:
        conn.close()


def ejecutar(pedido: dict, hosts_permitidos, *, hosts_globales=None, permitir_tls_inseguro: bool = False,
             sustituir=None) -> Respuesta:
    """Ejecuta un pedido normalizado.

    hosts_permitidos: hosts de la prueba («host» o «host:puerto»); vacío significa que nada se permite.
    hosts_globales: si se informa, el host también tiene que estar en esta lista.
    sustituir: función texto -> texto que resuelve ${variable} y ${SECRETO:nombre} (variables.py)."""
    inicio = time.monotonic()
    limite = inicio + _acotar(pedido.get("tiempo_maximo_s"), L.PASO_DEFECTO_S, L.PASO_MAX_S)
    conexion_s = _acotar(pedido.get("tiempo_conexion_s"), L.CONEXION_DEFECTO_S, L.CONEXION_MAX_S)
    inseguro = bool(pedido.get("tls_inseguro_pedido"))
    if inseguro and not permitir_tls_inseguro:
        raise ErrorCliente("pedido_invalido", "El pedido usa -k pero la prueba no activó permitir_tls_inseguro")
    ctx = _contexto(inseguro)
    metodo, url, cabeceras, cuerpo = _preparar(pedido, sustituir)
    seguir = bool(pedido.get("seguir_redirecciones"))
    max_redir = pedido.get("max_redirecciones")
    max_redir = L.REDIRECCIONES_DEFECTO if max_redir is None else max(0, min(int(max_redir), L.REDIRECCIONES_MAX))
    comprimido = bool(pedido.get("comprimido"))
    if comprimido and not any(n.lower() == "accept-encoding" for n, _ in cabeceras):
        cabeceras.append(("Accept-Encoding", "gzip, deflate"))
    advertencias, saltos = [], []
    if inseguro:
        advertencias.append("Verificación de certificado desactivada")
    while True:
        esquema, host, puerto, objetivo = _partes(url)
        if not _declarado(host, puerto, hosts_permitidos) or \
                (hosts_globales is not None and not _declarado(host, puerto, hosts_globales)):
            raise ErrorCliente("host_no_permitido", "El host no está entre los destinos permitidos de la prueba")
        host_cab = next((v for n, v in cabeceras if n.lower() == "host"), None)
        if host_cab is not None and not host_cabecera_permitido(host_cab, esquema, hosts_permitidos, hosts_globales):
            raise ErrorCliente("host_no_permitido", "La cabecera Host no nombra un host permitido de la prueba")
        if esquema == "http" and "Conexión sin cifrar (http)" not in advertencias:
            advertencias.append("Conexión sin cifrar (http)")
        estado, razon, cabs, datos, truncado = _una_vez(esquema, host, puerto, objetivo, metodo, cabeceras,
                                                        cuerpo, ctx, conexion_s, limite, comprimido)
        ubicacion = next((v for k, v in cabs if k.lower() == "location"), None)
        if not (seguir and estado in REDIRECCIONES and ubicacion):
            break
        if len(saltos) >= max_redir:
            raise ErrorCliente("limite", "Se superó el máximo de redirecciones")
        destino = urljoin(url, ubicacion)
        _, host2, puerto2, _ = _partes(destino)
        saltos.append({"estado": estado, "desde": url, "hacia": destino})
        if (host2, puerto2) != (host, puerto):
            # Como curl con la Host propia, y además sin credenciales ni cabeceras con nombre de secreto
            # (X-Api-Key, X-Auth-Token...): el otro host declarado puede no merecer la misma confianza.
            cabeceras = [(n, v) for n, v in cabeceras if n.lower() != "host" and not cabecera_sensible(n)]
        if estado in (301, 302, 303) and metodo != "HEAD":
            metodo, cuerpo = "GET", None
            cabeceras = [(n, v) for n, v in cabeceras if n.lower() not in ("content-type", "content-length")]
        url = destino
    return Respuesta(estado=estado, razon=razon, cabeceras=cabs, cuerpo=datos, truncado=truncado, url_final=url,
                     redirecciones=saltos, tiempo_ms=int((time.monotonic() - inicio) * 1000),
                     advertencias=advertencias)
