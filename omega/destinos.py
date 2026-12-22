"""Validación de destinos salientes (anti-SSRF) compartida por DefectDojo, GitHub/GitLab e inteligencia.

La comprobación se hace al conectar, sobre las direcciones que devuelve la resolución DNS, y el socket se
abre contra una de esas direcciones ya validadas: así un nombre que resuelve a una IP interna, o que cambia
de respuesta entre la validación y la conexión (DNS rebinding), no llega a destino. También cubre las
redirecciones, porque cada salto abre su propia conexión por el mismo manejador.

Se rechazan direcciones privadas, loopback, link-local, reservadas y las de metadata de nube. Un despliegue
con un servicio interno legítimo (p. ej. DefectDojo dentro del clúster) lo declara en
OMEGA_DESTINOS_INTERNOS (nombres exactos, IP o redes CIDR); el host de OMEGA_GITLAB_HOST (sin puerto) cuenta como
declarado. Las direcciones de metadata nunca se permiten.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request

from . import config

METADATA = (ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("100.100.100.200"),
            ipaddress.ip_address("fd00:ec2::254"), ipaddress.ip_address("192.0.0.192"))


class DestinoProhibido(OSError):
    """El destino resuelve a una dirección que OMEGA no puede alcanzar. El mensaje no incluye datos sensibles."""


def _normalizar(ip):
    mapeada = getattr(ip, "ipv4_mapped", None)
    return mapeada or ip


# Traducciones que embeben una IPv4 (NAT64 y 6to4): is_global no las rechaza en todas las versiones de Python.
TRADUCCION = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"),
              ipaddress.ip_network("2002::/16"))


def direccion_prohibida(ip) -> bool:
    ip = _normalizar(ip)
    if ip.version == 6 and any(ip in red for red in TRADUCCION):
        return True
    return ip in METADATA or not ip.is_global


def _permitido_por_lista(host: str, ip, lista) -> bool:
    for item in lista:
        if item == host:
            return True
        try:
            if ip in ipaddress.ip_network(item, strict=False):
                return True
        except ValueError:
            continue
    return False


def _resolver(host: str, puerto: int, espera: float | None):
    """getaddrinfo con tope de espera: la resolución del sistema no tiene timeout propio."""
    if espera is None:
        return socket.getaddrinfo(host, puerto, type=socket.SOCK_STREAM)
    salida = []

    def buscar():
        try:
            salida.append(socket.getaddrinfo(host, puerto, type=socket.SOCK_STREAM))
        except OSError as exc:
            salida.append(exc)

    hilo = threading.Thread(target=buscar, daemon=True)
    hilo.start()
    hilo.join(max(espera, 0.001))
    if not salida:
        raise TimeoutError("Se agotó el tiempo de la resolución DNS")
    if isinstance(salida[0], OSError):
        raise salida[0]
    return salida[0]


def resolver_seguro(host: str, puerto: int, permitidos: tuple | None = None, espera: float | None = None) -> list[str]:
    """Direcciones del host que se pueden usar. Falla con DestinoProhibido si alguna no está permitida.

    `espera` (segundos) acota la resolución DNS; sin ella espera lo que tarde el sistema."""
    # El GitLab corporativo lo fija el operador con OMEGA_GITLAB_HOST: también es un destino declarado.
    lista = (config.DESTINOS_INTERNOS + (config.host_sin_puerto(config.GITLAB_HOST),)) if permitidos is None else tuple(permitidos)
    host = (host or "").strip("[]").lower().rstrip(".")
    if not host:
        raise DestinoProhibido("Destino sin host")
    try:
        infos = _resolver(host, puerto, espera)
    except socket.gaierror:
        raise DestinoProhibido("No se pudo resolver el destino") from None
    aceptadas = []
    for info in infos:
        ip = _normalizar(ipaddress.ip_address(info[4][0].split("%")[0]))
        if ip in METADATA:
            raise DestinoProhibido("Destino no permitido: dirección de metadata")
        if direccion_prohibida(ip) and not _permitido_por_lista(host, ip, lista):
            raise DestinoProhibido("Destino no permitido: resuelve a una dirección interna "
                                   "(si es legítimo, declaralo en OMEGA_DESTINOS_INTERNOS)")
        if info[4][0] not in aceptadas:
            aceptadas.append(info[4][0])
    if not aceptadas:
        raise DestinoProhibido("No se pudo resolver el destino")
    return aceptadas


def validar_url(url: str, http_permitido=frozenset()) -> None:
    """Valida una URL https antes de pedirla (para errores tempranos; la conexión vuelve a validar).

    Acepta http solo si el host está en http_permitido (vacío por defecto: solo https)."""
    from urllib.parse import urlsplit
    partes = urlsplit(url)
    if not partes.hostname:
        raise DestinoProhibido("Solo se admiten destinos https")
    if partes.scheme == "http" and partes.hostname.lower() in _hosts(http_permitido):
        resolver_seguro(partes.hostname, partes.port or 80)
        return
    if partes.scheme != "https":
        raise DestinoProhibido("Solo se admiten destinos https")
    resolver_seguro(partes.hostname, partes.port or 443)


def _hosts(permitidos) -> frozenset:
    return frozenset(h.lower().rstrip(".") for h in permitidos or ())


def _conectar(direccion, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
    """Conecta a la primera IP validada que responda. Con `timeout` numérico, ese tiempo es el total de la
    resolución DNS y de todos los intentos, no el de cada dirección."""
    host, puerto = direccion
    acotado = isinstance(timeout, (int, float)) and not isinstance(timeout, bool)
    limite = time.monotonic() + timeout if acotado else None
    ultimo = None
    for ip in resolver_seguro(host, puerto, espera=timeout if acotado else None):
        resto = timeout
        if acotado:
            resto = limite - time.monotonic()
            if resto <= 0:
                raise TimeoutError("Se agotó el tiempo para conectar")
        try:
            return socket.create_connection((ip, puerto), resto, source_address)
        except OSError as exc:
            ultimo = exc
    raise ultimo or DestinoProhibido("No se pudo conectar")


class ConexionSegura(http.client.HTTPSConnection):
    """HTTPSConnection que valida la resolución y verifica el certificado contra el nombre original."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _conectar


class ManejadorHTTPSSeguro(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext | None = None):
        super().__init__(context=context or ssl.create_default_context())

    def https_open(self, req):
        return self.do_open(ConexionSegura, req, context=self._context)


class ConexionSeguraHTTP(http.client.HTTPConnection):
    """HTTPConnection que valida la resolución y conecta contra la IP ya validada (solo hosts declarados)."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _conectar


class ManejadorHTTPSeguro(urllib.request.HTTPHandler):
    """http plano solo hacia los hosts declarados; el resto (también por redirección) se rechaza."""

    def __init__(self, permitidos):
        super().__init__()
        self._permitidos = _hosts(permitidos)

    def http_open(self, req):
        from urllib.parse import urlsplit
        host = (urlsplit(req.full_url).hostname or "").lower().rstrip(".")
        if host not in self._permitidos:
            raise urllib.error.URLError(DestinoProhibido("Destino http no declarado"))
        return self.do_open(ConexionSeguraHTTP, req)


class _SoloHTTPS(urllib.request.HTTPHandler):
    """Rechaza http plano, incluso si llega por una redirección."""

    def http_open(self, req):
        raise urllib.error.URLError(DestinoProhibido("Solo se admiten destinos https"))


def opener(*manejadores, context: ssl.SSLContext | None = None, http_permitido=frozenset()):
    """Opener de urllib cuyas conexiones https pasan por la validación de destinos.

    http_permitido (vacío por defecto) declara hosts a los que se admite http sin cifrar."""
    # ProxyHandler({}) ignora HTTPS_PROXY: con un proxy la validación se haría contra el proxy y no contra el destino.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), ManejadorHTTPSSeguro(context),
                                       ManejadorHTTPSeguro(http_permitido) if http_permitido else _SoloHTTPS(),
                                       *manejadores)
