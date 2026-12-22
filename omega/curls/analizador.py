"""Analizador de comandos curl (sección 4 de docs/curls-adhoc-diseno.md).

Convierte el texto que pegó el admin en pedidos normalizados. Es puro: no ejecuta nada, no resuelve DNS, no lee
archivos y no usa shell. El texto se tokeniza con un lector propio que entiende lo que un shell haría con las
comillas, pero que rechaza todo lo que ejecutaría algo (operadores, sustituciones, variables de entorno).
Los mensajes de error citan la opción y la posición, nunca valores.
"""
from __future__ import annotations

import json
import re
from collections import namedtuple
from urllib.parse import quote, unquote_plus, urlsplit

from . import limites as L
from . import marcadores

Token = namedtuple("Token", "texto linea columna")

METODOS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
CABECERAS_PROHIBIDAS = frozenset({"content-length", "transfer-encoding", "connection", "upgrade",
                                  "expect", "te", "trailer"})
CABECERAS_SECRETAS = frozenset({"authorization", "cookie", "x-api-key", "x-auth-token", "x-csrf-token",
                                "x-amz-security-token"})
CLAVES_SECRETAS = frozenset({"password", "passwd", "clave", "contrasena", "contraseña", "token", "access_token",
                             "refresh_token", "id_token", "secret", "client_secret", "apikey", "api_key",
                             "authorization"})
BOUNDARY = "----OmegaCurlBoundary0001"

_RE_DOLAR = marcadores.RE_MARCA
_RE_PORCENTAJE = re.compile(r"%[A-Za-z_][A-Za-z0-9_]{2,}%")
_RE_ESQUEMA = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")
_RE_ESQUEMA_SIN_BARRAS = re.compile(r"^(file|gopher|dict|ldap|ldaps|ftp|ftps|sftp|scp|smb|smbs|telnet|tftp|mqtt|"
                                    r"imap|imaps|pop3|pop3s|smtp|smtps|rtsp|ws|wss):", re.I)
_RE_NOMBRE_CABECERA = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_RE_HOST_CABECERA = re.compile(r"(?i)^(?:[a-z0-9_.-]{1,253}|\[[0-9a-f:.]+\])(?::\d{1,5})?$")
_RE_JSON_CRED = re.compile(r'("(?P<k>[^"\\]+)"\s*:\s*)"(?P<v>(?:[^"\\]|\\.)*)"')

MSG_ENTORNO = ("No se admiten variables de entorno ($VAR, ${VAR}, %VAR%): OMEGA no las lee. Para un secreto usá "
               "${SECRETO:nombre}; para un valor común usá ${nombre} y definilo en variables.")
MSG_ARCHIVOS = ("OMEGA no lee ni escribe archivos del servidor. Pegá el contenido en la prueba (en -d o "
                "--data-raw) o cargalo como variable.")
MSG_CERTIFICADOS = ("OMEGA verifica contra el almacén de confianza del sistema. Para certificados propios pedí al "
                    "operador que los agregue al despliegue.")
MSG_PROXY = "Los proxies cambian el destino real y escapan a la validación SSRF. Quitá la opción."
MSG_RED = ("OMEGA decide la dirección de destino; no se puede fijar. Quitá la opción o declará el host en los "
           "destinos permitidos.")
MSG_PROTOCOLO = "Solo se admiten los protocolos http y https. Quitá la opción."
MSG_AUTH = ("Ese tipo de autenticación no está soportado todavía. Usá -H \"Authorization: ...\" con un secreto "
            "si el servicio lo permite.")
MSG_ENCADENAR = "Escribí un pedido por línea y encadenalos con variables."
MSG_TLS_DEBIL = "Se mantiene la configuración TLS segura del sistema. Quitá la opción."
MSG_TLS_INSEGURO = ("activá permitir_tls_inseguro en la prueba si realmente necesitás saltear la verificación "
                    "del certificado")


def _grupo(mensaje, *nombres):
    return {n: mensaje for n in nombres}


RECHAZADAS: dict[str, str] = {}
RECHAZADAS.update(_grupo(MSG_ARCHIVOS, "--output", "--remote-name", "--upload-file", "--config", "--dump-header",
                         "--cookie-jar", "--stderr", "--trace", "--trace-ascii", "--trace-time", "--libcurl",
                         "--netrc", "--netrc-file", "--remote-header-name", "--create-dirs", "--time-cond",
                         "--etag-save", "--etag-compare", "--output-dir", "--hsts", "--alt-svc"))
RECHAZADAS.update(_grupo(MSG_CERTIFICADOS, "--cacert", "--capath", "--cert", "--cert-type", "--key", "--key-type",
                         "--pass", "--crlfile", "--pinnedpubkey", "--proxy-cacert"))
RECHAZADAS.update(_grupo(MSG_PROXY, "--proxy", "--proxy-user", "--proxytunnel", "--socks4", "--socks4a",
                         "--socks5", "--socks5-hostname", "--preproxy", "--noproxy"))
RECHAZADAS.update(_grupo(MSG_RED, "--resolve", "--connect-to", "--interface", "--unix-socket",
                         "--abstract-unix-socket", "--local-port", "--dns-servers", "--dns-interface", "--doh-url"))
RECHAZADAS.update(_grupo(MSG_PROTOCOLO, "--proto", "--proto-redir", "--proto-default"))
RECHAZADAS.update(_grupo(MSG_AUTH, "--digest", "--ntlm", "--negotiate", "--anyauth", "--aws-sigv4", "--delegation",
                         "--krb", "--sasl-authzid"))
RECHAZADAS.update(_grupo(MSG_ENCADENAR, "--next", "--parallel", "--parallel-max"))
RECHAZADAS.update(_grupo("OMEGA no admite esa opción de enlace con el sistema. Quitala.", "--engine", "--ech",
                         "--ssl-sessions"))
RECHAZADAS.update(_grupo(MSG_TLS_DEBIL, "--tlsv1", "--tlsv1.0", "--tlsv1.1", "--sslv2", "--sslv3", "--ciphers",
                         "--tls13-ciphers", "--tls-max", "--ssl-allow-beast", "--ssl-revoke-best-effort",
                         "--doh-insecure", "--proxy-insecure"))

CORTAS_RECHAZADAS = {"o": "--output", "O": "--remote-name", "T": "--upload-file", "K": "--config",
                     "D": "--dump-header", "c": "--cookie-jar", "E": "--cert", "x": "--proxy",
                     "U": "--proxy-user", "p": "--proxytunnel", "J": "--remote-header-name", "z": "--time-cond",
                     "Z": "--parallel", ":": "--next", "1": "--tlsv1", "2": "--sslv2", "3": "--sslv3"}
CORTAS = {"s": "--silent", "S": "--show-error", "i": "--include", "v": "--verbose", "f": "--fail",
          "N": "--no-buffer", "L": "--location", "k": "--insecure", "G": "--get", "I": "--head", "g": "--globoff",
          "4": "--ipv4", "6": "--ipv6", "#": "--progress-bar", "X": "--request", "H": "--header", "d": "--data",
          "F": "--form", "u": "--user", "A": "--user-agent", "e": "--referer", "b": "--cookie",
          "w": "--write-out", "m": "--max-time", **CORTAS_RECHAZADAS}

CON_VALOR = frozenset({"--request", "--header", "--data", "--data-raw", "--data-binary", "--data-ascii",
                       "--data-urlencode", "--form", "--json", "--user", "--user-agent", "--referer", "--cookie",
                       "--max-redirs", "--max-time", "--connect-timeout", "--url", "--oauth2-bearer",
                       "--write-out", "--retry", "--retry-delay", "--retry-max-time", "--keepalive-time",
                       "--expect100-timeout"})
SIN_VALOR = frozenset({"--get", "--head", "--location", "--compressed", "--http1.1", "--insecure"})
IGNORADAS_SIN_AVISO = frozenset({"--silent", "--show-error", "--include", "--verbose", "--no-keepalive",
                                 "--no-buffer"})
IGNORADAS_CON_AVISO = {
    "--fail": "Se ignora: el criterio de la prueba, no la opción, decide el éxito.",
    "--http2": "Se ignora: OMEGA usa HTTP/1.1.", "--http2-prior-knowledge": "Se ignora: OMEGA usa HTTP/1.1.",
    "--http3": "Se ignora: OMEGA usa HTTP/1.1.",
    "--tcp-nodelay": "Se ignora: no cambia lo que se evalúa.", "--tcp-fastopen": "Se ignora: no cambia lo que se evalúa.",
    "--keepalive-time": "Se ignora: cada pedido abre su conexión.", "--no-sessionid": "Se ignora.",
    "--no-alpn": "Se ignora.", "--no-npn": "Se ignora.",
    "--ipv4": "Se ignora: OMEGA elige entre las direcciones ya validadas.",
    "--ipv6": "Se ignora: OMEGA elige entre las direcciones ya validadas.",
    "--tr-encoding": "Se ignora.", "--path-as-is": "Se ignora.",
    "--globoff": "Se ignora: OMEGA no expande {} ni [].",
    "--retry": "Se ignora: se ejecuta una sola vez porque los reintentos esconden fallas.",
    "--retry-delay": "Se ignora: se ejecuta una sola vez.", "--retry-max-time": "Se ignora: se ejecuta una sola vez.",
    "--retry-connrefused": "Se ignora: se ejecuta una sola vez.",
    "--progress-bar": "Se ignora: solo cambia la presentación.", "--no-progress-meter": "Se ignora.",
    "--write-out": "Se ignora: el criterio expresa lo que se quiere medir.",
    "--styled-output": "Se ignora.", "--no-styled-output": "Se ignora.", "--ssl-no-revoke": "Se ignora.",
    "--tlsv1.2": "Se ignora: OMEGA ya exige TLS 1.2 como mínimo.",
    "--tlsv1.3": "Se trata como preferencia: OMEGA no fuerza TLS 1.3.",
    "--expect100-timeout": "Se ignora.",
}
# Opciones sin valor entre las ignoradas con aviso (el resto de IGNORADAS_CON_AVISO ya está en CON_VALOR).
SIN_VALOR = SIN_VALOR | IGNORADAS_SIN_AVISO | (frozenset(IGNORADAS_CON_AVISO) - CON_VALOR)
CONOCIDAS = SIN_VALOR | CON_VALOR | frozenset(RECHAZADAS) | {"--oauth2-bearer"}


class ErrorCurl(ValueError):
    """El texto no se puede aceptar. El mensaje dice qué opción es, por qué y qué cambiar."""

    def __init__(self, mensaje, *, opcion="", comando=0, linea=0, columna=0):
        self.mensaje = mensaje
        self.opcion = opcion
        self.comando = comando
        self.linea = linea
        self.columna = columna
        ubicacion = f"Comando {comando}, línea {linea}, columna {columna}: " if comando else ""
        super().__init__(ubicacion + mensaje)

    def a_dict(self) -> dict:
        return {"mensaje": self.mensaje, "opcion": self.opcion,
                "posicion": {"comando": self.comando, "linea": self.linea, "columna": self.columna}}


def _marca(nombre: str) -> str:
    return "${SECRETO:" + nombre + "}"


class _Lector:
    """Tokenizador de un texto con uno o más comandos curl (un comando por línea lógica)."""

    def __init__(self, texto: str, base: int):
        self.t = texto
        self.n = len(texto)
        self.base = base
        self.comandos: list[list[Token]] = []

    def pos(self, i):
        return self.t.count("\n", 0, i) + 1, i - (self.t.rfind("\n", 0, i) + 1) + 1

    def falla(self, mensaje, i, opcion=""):
        linea, col = self.pos(i)
        raise ErrorCurl(mensaje, opcion=opcion, comando=self.base + len(self.comandos) + 1, linea=linea, columna=col)

    def operador(self, op, i):
        self.falla(f"OMEGA no interpreta shell: `{op}` no se admite. Escribí el comando sin operadores; para "
                   "encadenar pedidos poné un curl por línea o usá pasos.", i, op)

    def dolar(self, i):
        sig = self.t[i + 1:i + 2]
        if sig == "(":
            self.operador("$(...)", i)
        if sig == "{":
            m = _RE_DOLAR.match(self.t, i)
            if m:
                return m.group(0), m.end()
            self.falla(MSG_ENTORNO, i, "${...}")
        if sig and (sig.isalnum() or sig in "_@*#?!$-"):
            self.falla(MSG_ENTORNO, i, "$VAR")
        return "$", i + 1

    def ansi(self, i):
        t, n, j = self.t, self.n, i + 2
        salida, pend = [], bytearray()

        def vaciar():
            if pend:
                salida.append(pend.decode("utf-8", "replace"))
                pend.clear()
        simples = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "v": "\v",
                   "\\": "\\", "'": "'", '"': '"', "?": "?"}
        while True:
            if j >= n:
                self.falla("Comilla $'...' sin cerrar.", i)
            ch = t[j]
            if ch == "'":
                vaciar()
                return "".join(salida), j + 1
            if ch == "\\" and j + 1 < n:
                e = t[j + 1]
                if e == "x":
                    m = re.match(r"[0-9a-fA-F]{1,2}", t[j + 2:j + 4])
                    if m:
                        pend.append(int(m.group(), 16))
                        j += 2 + len(m.group())
                        continue
                if e in "01234567":
                    m = re.match(r"[0-7]{1,3}", t[j + 1:j + 4])
                    pend.append(int(m.group(), 8) & 255)
                    j += 1 + len(m.group())
                    continue
                vaciar()
                if e in "uU":
                    ancho = 4 if e == "u" else 8
                    m = re.match("[0-9a-fA-F]{1,%d}" % ancho, t[j + 2:j + 2 + ancho])
                    if m:
                        try:
                            salida.append(chr(int(m.group(), 16)))
                        except (ValueError, OverflowError):
                            self.falla("Escape unicode inválido en $'...'.", j)
                        j += 2 + len(m.group())
                        continue
                salida.append(simples.get(e, "\\" + e))
                j += 2
                continue
            vaciar()
            salida.append(ch)
            j += 1

    def doble(self, i):
        t, n, j = self.t, self.n, i + 1
        salida = []
        while True:
            if j >= n:
                self.falla("Comilla doble sin cerrar.", i)
            ch = t[j]
            if ch == '"':
                return "".join(salida), j + 1
            if ch == "\\" and j + 1 < n:
                sig = t[j + 1]
                if sig == "\n":
                    j += 2
                elif sig in '\\"$`':
                    salida.append(sig)
                    j += 2
                else:
                    salida.append("\\")
                    j += 1
                continue
            if ch == "$":
                texto, j = self.dolar(j)
                salida.append(texto)
                continue
            if ch == "`":
                self.operador("`...`", j)
            salida.append(ch)
            j += 1

    def leer(self) -> list[list[Token]]:
        t, n = self.t, self.n
        actual: list[Token] = []
        buf: list[str] = []
        visible: list[str] = []  # lo que está fuera de comillas simples (para detectar %VAR%)
        activa = False
        inicio = 0
        i = 0

        def cerrar():
            nonlocal activa, buf, visible
            if not activa:
                return
            texto = "".join(buf)
            if any(ord(c) < 32 and c not in "\t\n\r" or ord(c) == 127 for c in texto):
                self.falla("El comando tiene caracteres de control.", inicio)
            if _RE_PORCENTAJE.search("".join(visible)):
                self.falla(MSG_ENTORNO, inicio, "%VAR%")
            linea, col = self.pos(inicio)
            actual.append(Token(texto, linea, col))
            activa, buf, visible = False, [], []

        def agregar(texto, simple=False):
            nonlocal activa, inicio
            if not activa:
                activa, inicio = True, self.marca
            buf.append(texto)
            if not simple:
                visible.append(texto)

        while i < n:
            c = t[i]
            self.marca = i
            if c == "\n":
                cerrar()
                if actual:
                    self.comandos.append(actual)
                    actual = []
                i += 1
            elif c in " \t\r":
                cerrar()
                i += 1
            elif c == "#" and not activa:
                while i < n and t[i] != "\n":
                    i += 1
            elif c in "$>" and not activa and not actual and t[i + 1:i + 2] in (" ", "\t"):
                i += 1  # prompt de consola pegado
            elif c == "\\":
                m = re.match(r"\\[ \t]*\n", t[i:])
                if m:
                    i += m.end()
                elif i + 1 < n:
                    agregar(t[i + 1])
                    i += 2
                else:
                    i += 1
            elif c == "'":
                fin = t.find("'", i + 1)
                if fin < 0:
                    self.falla("Comilla simple sin cerrar.", i)
                agregar(t[i + 1:fin], simple=True)
                i = fin + 1
            elif c == '"':
                texto, i = self.doble(i)
                agregar(texto)
            elif c == "$":
                if t[i + 1:i + 2] == "'":
                    texto, i = self.ansi(i)
                else:
                    texto, i = self.dolar(i)
                agregar(texto)
            elif c == "`":
                if re.match(r"`[ \t]*(\n|$)", t[i:]):
                    self.falla("El ` al final de la línea es de PowerShell. Usá \\ para continuar la línea.", i, "`")
                self.operador("`...`", i)
            elif c == "^":
                if i + 1 >= n or t[i + 1] in "\"\n&|<>^%\\ \t":
                    self.falla("El ^ es de cmd de Windows. Usá \\ para continuar la línea y comillas simples o "
                               "dobles normales.", i, "^")
                agregar(c)
                i += 1
            elif c in ";&|<>()":
                self.operador(c, i)
            elif c in "{}":
                self.operador("{}", i)
            else:
                agregar(c)
                i += 1
        self.marca = n
        cerrar()
        if actual:
            self.comandos.append(actual)
        return self.comandos


def _nombre_secreto(base: str, usados: set) -> str:
    nombre = re.sub(r"[^a-z0-9_]+", "_", base.lower()).strip("_") or "secreto"
    if not nombre[0].isalpha():
        nombre = "s_" + nombre
    nombre = nombre[:28]
    candidato, k = nombre, 1
    while candidato in usados:
        k += 1
        candidato = f"{nombre}_{k}"
    usados.add(candidato)
    return candidato


class _Armado:
    """Estado de un comando mientras se leen sus opciones."""

    def __init__(self, comando, permitir_tls_inseguro, secretos, usados, advertencias):
        self.comando = comando
        self.permitir_tls = permitir_tls_inseguro
        self.secretos = secretos
        self.usados = usados
        self.advertencias = advertencias
        self.url = None
        self.metodo = None
        self.head = False
        self.get = False
        self.cabeceras: list[tuple[str, str]] = []
        self.quitadas: set[str] = set()
        self.datos: list[tuple[str, str]] = []
        self.json: list[str] = []
        self.formulario: list[tuple[str, str]] = []
        self.usuario = None
        self.bearer = None
        self.cookies: list[str] = []
        self.seguir = False
        self.max_redir = L.REDIRECCIONES_DEFECTO
        self.max_tiempo = L.PASO_DEFECTO_S
        self.conexion = L.CONEXION_DEFECTO_S
        self.comprimido = False
        self.inseguro = False

    def error(self, mensaje, token, opcion=""):
        raise ErrorCurl(mensaje, opcion=opcion, comando=self.comando, linea=token.linea, columna=token.columna)

    def avisar(self, opcion, mensaje):
        aviso = {"opcion": opcion, "mensaje": mensaje, "comando": self.comando}
        if aviso not in self.advertencias:
            self.advertencias.append(aviso)

    def secreto(self, base, origen) -> str:
        nombre = _nombre_secreto(base, self.usados)
        self.secretos.append({"nombre": nombre, "origen": origen})
        return _marca(nombre)

    def numero(self, valor, token, opcion, minimo, maximo, entero=False):
        try:
            x = int(valor) if entero else float(valor)
        except ValueError:
            self.error(f"El valor de {opcion} tiene que ser un número.", token, opcion)
        if x < minimo:
            if entero and x == -1:
                self.error(f"{opcion} -1 (sin tope) no se admite: usá un máximo de {maximo}.", token, opcion)
            self.error(f"El valor de {opcion} tiene que ser como mínimo {minimo}.", token, opcion)
        if x > maximo:
            self.avisar(opcion, f"Se acotó a {maximo}, el máximo que admite OMEGA.")
            x = maximo
        return x


def _sin_archivo(a, valor, token, opcion):
    if valor.startswith("@"):
        a.error(f"{opcion} con @archivo no se admite. {MSG_ARCHIVOS}", token, opcion)


def _codificar(texto: str) -> str:
    """Codifica en porcentaje respetando los marcadores ${...}."""
    partes, previo = [], 0
    for m in _RE_DOLAR.finditer(texto):
        partes.append(quote(texto[previo:m.start()], safe=""))
        partes.append(m.group(0))
        previo = m.end()
    partes.append(quote(texto[previo:], safe=""))
    return "".join(partes)


def _aplicar(a: _Armado, nombre: str, valor, token: Token):
    if nombre in ("--silent", "--show-error", "--include", "--verbose", "--no-keepalive", "--no-buffer"):
        return
    if nombre in IGNORADAS_CON_AVISO:
        a.avisar(nombre, IGNORADAS_CON_AVISO[nombre])
        return
    if nombre == "--request":
        metodo = valor.upper()
        if metodo not in METODOS:
            a.error(f"Método no admitido. Los métodos válidos son: {', '.join(METODOS)}.", token, nombre)
        a.metodo = metodo
    elif nombre == "--url":
        _poner_url(a, valor, token)
    elif nombre == "--header":
        _sin_archivo(a, valor, token, nombre)
        _cabecera(a, valor, token)
    elif nombre in ("--data", "--data-ascii", "--data-binary"):
        _sin_archivo(a, valor, token, nombre)
        if nombre != "--data-binary":
            valor = valor.replace("\r", "").replace("\n", "")
        a.datos.append(("crudo", valor))
    elif nombre == "--data-raw":
        a.datos.append(("crudo", valor))
    elif nombre == "--data-urlencode":
        igual, arroba = valor.find("="), valor.find("@")
        if igual < 0 and arroba >= 0:
            a.error(f"--data-urlencode con @archivo no se admite. {MSG_ARCHIVOS}", token, nombre)
        if igual >= 0:
            clave, contenido = valor[:igual], valor[igual + 1:]
            a.datos.append(("crudo", (clave + "=" if clave else "") + _codificar(contenido)))
        else:
            a.datos.append(("crudo", _codificar(valor)))
    elif nombre == "--form":
        clave, igual, contenido = valor.partition("=")
        if not igual or not clave or any(c in clave for c in '"\r\n'):
            a.error("-F espera campo=valor.", token, nombre)
        if contenido.startswith(("@", "<")):
            a.error(f"-F con archivo no se admite. {MSG_ARCHIVOS}", token, nombre)
        if re.search(r";\s*(filename|headers)=", contenido, re.I):
            a.error(f"-F con filename o headers no se admite. {MSG_ARCHIVOS}", token, nombre)
        contenido = re.sub(r";\s*type=[^;]*$", "", contenido, flags=re.I)
        a.formulario.append((clave, contenido))
    elif nombre == "--json":
        _sin_archivo(a, valor, token, nombre)
        a.json.append(valor)
    elif nombre == "--user":
        usuario, dos, clave = valor.partition(":")
        if not dos:
            a.error("-u necesita usuario:clave (OMEGA no puede pedir la clave por consola).", token, nombre)
        if clave and "${" not in clave:
            clave = a.secreto("auth_basic_clave", "-u, clave")
        a.usuario = {"usuario": usuario, "clave": clave}
    elif nombre == "--oauth2-bearer":
        a.bearer = valor if "${" in valor else a.secreto("auth_bearer", "--oauth2-bearer")
    elif nombre == "--user-agent":
        _cabecera(a, "User-Agent: " + valor, token)
    elif nombre == "--referer":
        _cabecera(a, "Referer: " + valor, token)
    elif nombre == "--cookie":
        if "=" not in valor:
            a.error(f"-b sin nombre=valor se interpreta como archivo de cookies. {MSG_ARCHIVOS}", token, nombre)
        a.cookies.append(valor)
    elif nombre == "--get":
        a.get = True
    elif nombre == "--head":
        a.head = True
    elif nombre == "--location":
        a.seguir = True
    elif nombre == "--max-redirs":
        a.max_redir = a.numero(valor, token, nombre, 0, L.REDIRECCIONES_MAX, entero=True)
    elif nombre == "--max-time":
        a.max_tiempo = a.numero(valor, token, nombre, 0.001, L.PASO_MAX_S)
    elif nombre == "--connect-timeout":
        a.conexion = a.numero(valor, token, nombre, 0.001, L.CONEXION_MAX_S)
    elif nombre == "--compressed":
        a.comprimido = True
    elif nombre == "--http1.1":
        pass
    elif nombre == "--insecure":
        if not a.permitir_tls:
            a.error(MSG_TLS_INSEGURO[0].upper() + MSG_TLS_INSEGURO[1:] + ".", token, nombre)
        a.inseguro = True
        a.avisar(nombre, "Verificación de certificado desactivada por decisión explícita de la prueba.")


def _poner_url(a: _Armado, valor: str, token: Token):
    if a.url is not None:
        a.error("Hay más de una URL en el comando: escribí un pedido por línea.", token)
    if any(ord(c) < 32 or ord(c) == 127 for c in valor):
        a.error("La URL tiene caracteres de control.", token)
    m = _RE_ESQUEMA.match(valor)
    if m and m.group(1).lower() not in ("http", "https"):
        a.error(f"Protocolo {m.group(1).lower()} no admitido. {MSG_PROTOCOLO}", token)
    if not m:
        if _RE_ESQUEMA_SIN_BARRAS.match(valor):
            a.error(f"Protocolo {valor.split(':')[0].lower()} no admitido. {MSG_PROTOCOLO}", token)
        valor = "https://" + valor
        a.avisar("url", "La URL no tenía esquema: se asumió https.")
    valor = valor.split("#", 1)[0]
    try:
        partes = urlsplit(valor)
        partes.port
    except ValueError:
        a.error("La URL no es válida.", token)
    if not partes.hostname:
        a.error("La URL no tiene host.", token)
    if "@" in partes.netloc:
        a.error("La URL con usuario:clave no se admite. Usá -u usuario:clave.", token)
    if "${" in partes.netloc:
        a.error("El host de la URL no puede ser una variable: tiene que estar escrito en el comando.", token)
    a.url = _secretizar_url(a, valor)


def _secretizar_url(a: _Armado, url: str) -> str:
    base, signo, query = url.partition("?")
    if not signo:
        return url
    partes = []
    for par in query.split("&"):
        clave, igual, valor = par.partition("=")
        if igual and valor and "${" not in valor and unquote_plus(clave).lower() in CLAVES_SECRETAS:
            par = clave + "=" + a.secreto("campo_" + unquote_plus(clave), f"parámetro de la URL, campo {clave}")
        partes.append(par)
    return base + "?" + "&".join(partes)


def _cabecera(a: _Armado, texto: str, token: Token):
    nombre, dos, valor = texto.partition(":")
    if not dos:
        nombre, pc, _ = texto.partition(";")
        if not pc:
            a.error("La cabecera tiene que ser «Nombre: valor».", token, "--header")
        valor = ""
    nombre, valor = nombre.strip(), valor.strip()
    if not _RE_NOMBRE_CABECERA.match(nombre):
        a.error("El nombre de la cabecera no es válido.", token, "--header")
    bajo = nombre.lower()
    if bajo in CABECERAS_PROHIBIDAS or bajo.startswith("proxy-"):
        a.error(f"La cabecera {nombre} no se admite. El cliente la fija solo.", token, "--header")
    if bajo == "host" and dos and valor:
        if "${" in valor:
            a.error("La cabecera Host no puede llevar variables: escribí el host.", token, "--header")
        if not _RE_HOST_CABECERA.match(valor):
            a.error("La cabecera Host tiene que ser «nombre» o «nombre:puerto».", token, "--header")
        if any(n.lower() == "host" for n, _ in a.cabeceras):
            a.error("La cabecera Host va una sola vez.", token, "--header")
        a.avisar("--header", f"La cabecera Host «{valor}» tiene que estar en hosts_permitidos de la prueba; "
                             "la conexión igual va al host de la URL.")
    if any(c in valor for c in "\r\n") or any(ord(c) < 32 and c != "\t" for c in valor):
        a.error("El valor de la cabecera tiene saltos de línea o caracteres de control.", token, "--header")
    if not dos and valor == "" and texto.rstrip().endswith(";"):
        a.cabeceras.append((nombre, ""))
        return
    if dos and valor == "":
        a.quitadas.add(bajo)
        a.cabeceras = [(n, v) for n, v in a.cabeceras if n.lower() != bajo]
        return
    a.cabeceras.append((nombre, _secretizar_cabecera(a, nombre, valor)))


def _secretizar_cookies(a: _Armado, valor: str, origen: str, token=None) -> str:
    pares = []
    for par in valor.split(";"):
        par = par.strip()
        if not par:
            continue
        clave, igual, v = par.partition("=")
        if igual and v and "${" not in v:
            par = f"{clave}=" + a.secreto("cookie_" + clave, f"{origen}, cookie {clave}")
        pares.append(par)
    return "; ".join(pares)


def _secretizar_cabecera(a: _Armado, nombre: str, valor: str) -> str:
    bajo = nombre.lower()
    if "${" in valor:
        return valor
    if bajo == "cookie":
        return _secretizar_cookies(a, valor, "cabecera Cookie")
    es_secreta = bajo in CABECERAS_SECRETAS or any(p in bajo for p in ("token", "secret", "key", "password", "auth"))
    if not es_secreta:
        return valor
    base, origen = "cabecera_" + bajo.replace("-", "_"), f"cabecera {nombre}"
    if bajo == "authorization":
        esquema, espacio, resto = valor.partition(" ")
        if espacio and resto.strip():
            return f"{esquema} {a.secreto(base, origen)}"
    return a.secreto(base, origen)


def _secretizar_json(a: _Armado, texto: str) -> str:
    def sub(m):
        clave, valor = m.group("k"), m.group("v")
        if clave.lower() in CLAVES_SECRETAS and valor and "${" not in valor:
            marca = a.secreto("campo_" + clave, f"cuerpo JSON, campo {clave}")
            return m.group(1) + '"' + marca + '"'
        return m.group(0)
    return _RE_JSON_CRED.sub(sub, texto)


def _secretizar_form(a: _Armado, texto: str) -> str:
    pares = []
    for par in texto.split("&"):
        clave, igual, valor = par.partition("=")
        if igual and valor and "${" not in valor and unquote_plus(clave).strip().lower() in CLAVES_SECRETAS:
            par = clave + "=" + a.secreto("campo_" + unquote_plus(clave), f"cuerpo de formulario, campo {clave}")
        pares.append(par)
    return "&".join(pares)


def _cuerpo_y_metodo(a: _Armado, token: Token):
    """Arma el cuerpo normalizado y fija las cabeceras por defecto que curl agregaría."""
    nombres = {n.lower() for n, _ in a.cabeceras}
    tipo_contenido = next((v for n, v in a.cabeceras if n.lower() == "content-type"), "")
    cuerpo = None
    if a.formulario and (a.datos or a.json):
        a.error("No se puede combinar -F con -d ni --json.", token)
    if a.json and a.datos:
        a.error("No se puede combinar --json con -d.", token)
    if a.json:
        texto = "".join(a.json)
        try:
            json.loads(texto)
        except ValueError:
            a.error("El cuerpo de --json no es JSON válido.", token, "--json")
        cuerpo = {"tipo": "json", "texto": _secretizar_json(a, texto)}
        for n, v in (("Content-Type", "application/json"), ("Accept", "application/json")):
            if n.lower() not in nombres and n.lower() not in a.quitadas:
                a.cabeceras.append((n, v))
    elif a.datos:
        texto = "&".join(t for _, t in a.datos)
        if "json" in tipo_contenido.lower():
            cuerpo = {"tipo": "json", "texto": _secretizar_json(a, texto)}
        elif tipo_contenido:
            cuerpo = {"tipo": "texto", "texto": texto}
        else:
            cuerpo = {"tipo": "form", "texto": _secretizar_form(a, texto)}
            if "content-type" not in a.quitadas:
                a.cabeceras.append(("Content-Type", "application/x-www-form-urlencoded"))
    elif a.formulario:
        partes = []
        for clave, contenido in a.formulario:
            if clave.lower() in CLAVES_SECRETAS and contenido and "${" not in contenido:
                contenido = a.secreto("campo_" + clave, f"formulario multipart, campo {clave}")
            partes.append(f"--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{clave}\"\r\n\r\n{contenido}\r\n")
        cuerpo = {"tipo": "multipart", "texto": "".join(partes) + f"--{BOUNDARY}--\r\n"}
        a.cabeceras = [(n, v) for n, v in a.cabeceras if n.lower() != "content-type"]
        a.cabeceras.append(("Content-Type", f"multipart/form-data; boundary={BOUNDARY}"))
    return cuerpo


def _analizar_comando(tokens: list[Token], numero: int, permitir_tls, secretos, usados, advertencias) -> dict:
    primero = tokens[0]
    programa = re.split(r"[\\/]", primero.texto)[-1].lower()
    if programa not in ("curl", "curl.exe"):
        raise ErrorCurl("Cada comando tiene que empezar con curl. Si querés continuar un comando en otra línea, "
                        "terminá la anterior con \\.", comando=numero, linea=primero.linea, columna=primero.columna)
    a = _Armado(numero, permitir_tls, secretos, usados, advertencias)
    solo_posicionales = False
    i = 1
    while i < len(tokens):
        t = tokens[i]
        i += 1
        texto = t.texto
        if solo_posicionales or not texto.startswith("-") or texto == "-":
            _poner_url(a, texto, t)
            continue
        if texto == "--":
            solo_posicionales = True
            continue
        if texto.startswith("--"):
            nombre, igual, valor = texto.partition("=")
            _exigir_conocida(a, nombre, t)
            if nombre in CON_VALOR:
                if not igual:
                    if i >= len(tokens):
                        a.error(f"A {nombre} le falta el valor.", t, nombre)
                    valor = tokens[i].texto
                    i += 1
                _aplicar(a, nombre, valor, t)
            else:
                if igual:
                    a.error(f"{nombre} no lleva valor.", t, nombre)
                _aplicar(a, nombre, None, t)
            continue
        letras, j = texto[1:], 0
        while j < len(letras):
            nombre = CORTAS.get(letras[j])
            if nombre is None:
                a.error(f"Opción no reconocida: -{letras[j]}. OMEGA no puede saber qué efecto tiene, así que no la "
                        "ejecuta. Si no afecta el resultado de la prueba, quitala del comando.", t, "-" + letras[j])
            _exigir_conocida(a, nombre, t)
            if nombre in CON_VALOR:
                valor = letras[j + 1:]
                if not valor:
                    if i >= len(tokens):
                        a.error(f"A -{letras[j]} le falta el valor.", t, nombre)
                    valor = tokens[i].texto
                    i += 1
                _aplicar(a, nombre, valor, t)
                break
            _aplicar(a, nombre, None, t)
            j += 1
    if a.url is None:
        a.error("El comando no tiene URL.", primero)
    cuerpo = _cuerpo_y_metodo(a, primero)
    url = a.url
    if a.get and cuerpo and cuerpo["tipo"] in ("form", "texto", "json"):
        url += ("&" if "?" in url else "?") + cuerpo["texto"]
        cuerpo = None
    metodo = a.metodo or ("HEAD" if a.head else "POST" if cuerpo else "GET")
    cabeceras = list(a.cabeceras)
    nombres = {n.lower() for n, _ in cabeceras}
    if a.cookies:
        valor = _secretizar_cookies(a, "; ".join(a.cookies), "-b")
        previo = [v for n, v in cabeceras if n.lower() == "cookie"]
        cabeceras = [(n, v) for n, v in cabeceras if n.lower() != "cookie"] + [("Cookie", "; ".join(previo + [valor]))]
    if a.bearer and "authorization" not in nombres:
        cabeceras.append(("Authorization", "Bearer " + a.bearer))
    if a.comprimido and "accept-encoding" not in nombres:
        cabeceras.append(("Accept-Encoding", "gzip, deflate"))
    _validar_tamanos(a, primero, cabeceras, cuerpo)
    return {"metodo": metodo, "url": url, "cabeceras": [list(c) for c in cabeceras], "cuerpo": cuerpo,
            "auth_basica": a.usuario, "comprimido": a.comprimido, "seguir_redirecciones": a.seguir,
            "max_redirecciones": a.max_redir, "tiempo_maximo_s": a.max_tiempo, "tiempo_conexion_s": a.conexion,
            "tls_inseguro_pedido": a.inseguro}


def _exigir_conocida(a: _Armado, nombre: str, token: Token):
    if nombre in RECHAZADAS:
        a.error(f"La opción {nombre} no se admite. {RECHAZADAS[nombre]}", token, nombre)
    if nombre in CONOCIDAS:
        return
    candidatas = sorted(c for c in CONOCIDAS if c.startswith(nombre) and len(nombre) > 2)
    pista = f" ¿Quisiste decir {candidatas[0]}? OMEGA no acepta abreviaturas." if len(candidatas) == 1 else ""
    a.error(f"Opción no reconocida: {nombre}. OMEGA no puede saber qué efecto tiene, así que no la ejecuta. "
            f"Si no afecta el resultado de la prueba, quitala del comando.{pista}", token, nombre)


def _validar_tamanos(a: _Armado, token: Token, cabeceras, cuerpo):
    if len(cabeceras) > L.MAX_CABECERAS:
        a.error(f"Hay demasiadas cabeceras (máximo {L.MAX_CABECERAS}).", token)
    if sum(len(n) + len(v) + 4 for n, v in cabeceras) > L.MAX_CABECERAS_BYTES:
        a.error(f"Las cabeceras superan {L.MAX_CABECERAS_BYTES} bytes.", token)
    if cuerpo and len(cuerpo["texto"].encode("utf-8")) > L.MAX_CUERPO_ENVIADO:
        a.error(f"El cuerpo supera el máximo de {L.MAX_CUERPO_ENVIADO // 1024} KiB.", token)


def _revisar_marcadores(texto: str, comando: int):
    """Todo `${` del texto (también entre comillas) tiene que ser un marcador válido: si no, viajaría literal."""
    for m in re.finditer(r"\$\{", texto):
        if not _RE_DOLAR.match(texto, m.start()):
            malo = marcadores.invalidos(texto[m.start():])[0]
            linea = texto.count("\n", 0, m.start()) + 1
            columna = m.start() - (texto.rfind("\n", 0, m.start()) + 1) + 1
            raise ErrorCurl(marcadores.MENSAJE.format(malo=malo), opcion="${...}", comando=comando, linea=linea,
                            columna=columna)


def analizar(entrada, *, permitir_tls_inseguro: bool = False) -> dict:
    """Analiza un texto (o una lista de textos) con comandos curl.

    Devuelve {"pedidos", "secretos_a_cargar", "advertencias"} o levanta ErrorCurl sin haber ejecutado nada."""
    textos = [entrada] if isinstance(entrada, str) else list(entrada)
    if not textos or not all(isinstance(t, str) for t in textos):
        raise ErrorCurl("Falta el texto del comando curl.")
    if sum(len(t) for t in textos) > L.MAX_TEXTO_CURL:
        raise ErrorCurl(f"El texto supera el máximo de {L.MAX_TEXTO_CURL // 1024} KiB.")
    comandos: list[list[Token]] = []
    for texto in textos:
        texto = texto.replace("\r\n", "\n").replace("\ufeff", "")
        comandos += _Lector(texto, len(comandos)).leer()
        _revisar_marcadores(texto, len(comandos))
    if not comandos:
        raise ErrorCurl("No se encontró ningún comando curl.")
    if len(comandos) > L.MAX_COMANDOS:
        raise ErrorCurl(f"Hay más de {L.MAX_COMANDOS} comandos: partilos en pruebas o pasos.")
    secretos, usados, advertencias = [], set(), []
    pedidos = [_analizar_comando(tokens, n, permitir_tls_inseguro, secretos, usados, advertencias)
               for n, tokens in enumerate(comandos, 1)]
    return {"pedidos": pedidos, "secretos_a_cargar": secretos, "advertencias": advertencias}
