"""Enmascarado de lo sensible en la evidencia de las pruebas curl (sección 7 de docs/curls-adhoc-diseno.md).

Envuelve a omega/web/informe/estructura.py (`tapar` y `valores_secretos`) y lo extiende a cabeceras, cuerpos JSON y de
formulario, URL y valores conocidos de la ejecución. A diferencia de estructura.tapar, que deja los 4 primeros
caracteres, acá el tapado es completo (sección 7.2): la evidencia sale del objeto y un prefijo facilita correlacionar
tokens y reduce la entropía de los secretos cortos.
"""
from __future__ import annotations

import base64
import html
import json
import re
from urllib.parse import quote, unquote_plus, urlsplit, urlunsplit

from ..web.informe import estructura

TAPADO = "********"
MIN_SECRETO = 3
MAX_CUERPO_EVIDENCIA = 16 * 1024
MAX_PROFUNDIDAD = 50
MAX_VALOR_CABECERA = 4 * 1024

CABECERAS_SENSIBLES = frozenset({"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
                                 "x-auth-token", "x-csrf-token", "x-amz-security-token"})
PARTES_SENSIBLES = ("token", "secret", "key", "password", "auth")
CLAVES_SENSIBLES = frozenset({"password", "passwd", "clave", "contrasena", "contraseña", "token", "access_token",
                              "refresh_token", "id_token", "secret", "client_secret", "apikey", "api_key",
                              "authorization"})
_PARTES_CLAVE = ("password", "passwd", "secret", "token", "apikey", "api_key", "contrasena", "contraseña")
CABECERAS_CON_URL = frozenset({"location", "content-location", "referer", "refresh"})

MIN_PARCIAL_B64 = 6
_RE_PORCENTAJE = re.compile(r"%[0-9A-F]{2}")

_SENTINELA = "\ue000"
_RE_PREFIJO = re.compile(r"[^\n*\ue000]{4}\*{8}")
_RE_USUARIO_URL = re.compile(r"(?i)(?<![a-z0-9+.\-])((?=[0-9+.\-]*[a-z])[a-z0-9+.\-]*+://[^\s/:@'\"]*:)([^\s/@'\"]+)(@)")
# El patrón arranca en la palabra clave y no en un prefijo `[\w.\-]*`: un prefijo con `.` o `-` crea fronteras \b dentro
# de la cadena y vuelve cuadrático el costo sobre texto controlado por el servidor (`"a." * 8000`). El sufijo
# se acota a 128 caracteres por la misma razón (`"password" * 2000`). El prefijo y la comilla de apertura quedan fuera de la coincidencia y la sustitución no los toca.
_RE_CLAVE_VALOR = re.compile(
    r"""(?i)((?:password|passwd|clave|contrase[nñ]a|secret|token|api[_-]?key|authorization)[\w.\-]{0,128}+["']?"""
    r"""\s*[:=]\s*)(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([^\s&,;"'<>]+))""")
_RE_FORMULARIO = re.compile(r"^[^\s=&]+=[^&\n]*(?:&[^\s=&]+=[^&\n]*)*$")
_RE_ESQUEMA_AUTH = re.compile(r"^([A-Za-z][A-Za-z0-9._-]{0,19})\s+\S")


def cabecera_sensible(nombre: str) -> bool:
    bajo = str(nombre).lower()
    return bajo in CABECERAS_SENSIBLES or any(p in bajo for p in PARTES_SENSIBLES)


def clave_sensible(clave) -> bool:
    bajo = str(clave).lower().replace("-", "_")
    return bajo in CLAVES_SENSIBLES or any(p in bajo for p in _PARTES_CLAVE)


def tapar_linea_total(linea: str) -> str:
    """Segunda barrera para texto sin estructura: estructura.tapar(todo=True) sin los 4 caracteres de prefijo."""
    for valor in sorted(estructura.valores_secretos(linea), key=len, reverse=True):
        linea = linea.replace(valor, _SENTINELA)
    linea = estructura.tapar(linea, todo=True)
    return _RE_PREFIJO.sub(_SENTINELA, linea).replace(_SENTINELA, TAPADO)


def _base64_incrustado(crudo: bytes) -> set[str]:
    """Tramos del base64 que no cambian cuando el secreto va dentro de un texto mayor (`usuario:secreto`).

    Según el desplazamiento (0, 1 o 2 bytes antes) los primeros caracteres mezclan bits ajenos; el último también si
    el largo no es múltiplo de 3. El resto es idéntico, con o sin relleno y en la variante URL-safe."""
    tramos = set()
    for desplazamiento in range(3):
        relleno = b"\0" * desplazamiento
        crudo_total = relleno + crudo
        inicio = -(-desplazamiento * 8 // 6)
        for codificar in (base64.b64encode, base64.urlsafe_b64encode):
            texto = codificar(crudo_total).decode().rstrip("=")
            if len(crudo_total) % 3:
                texto = texto[:-1]
            tramos.add(texto[inicio:])
    return {t for t in tramos if len(t) >= MIN_PARCIAL_B64}


def _variantes(valor: str) -> set[str]:
    """El valor y las formas en que suele aparecer escrito: en porcentaje (hexadecimales en mayúscula y en minúscula), escapado en JSON o con `html.escape`, en base64 (exacto o dentro de un texto mayor), en hexadecimal o como entidades HTML (decimales y hexadecimales)."""
    porcentaje = {quote(valor, safe=""), quote(valor)}
    porcentaje |= {_RE_PORCENTAJE.sub(lambda m: m.group().lower(), p) for p in porcentaje}
    escapado = html.escape(valor)
    variantes = {valor, json.dumps(valor)[1:-1], json.dumps(valor, ensure_ascii=False)[1:-1], escapado,
                 html.escape(valor, quote=False), escapado.replace("&#x27;", "&#39;"),
                 escapado.replace("&#x27;", "&apos;")} | porcentaje
    crudo = valor.encode("utf-8")
    variantes.add(base64.b64encode(crudo).decode())
    variantes.add(base64.b64encode(crudo).decode().rstrip("="))
    variantes.add(base64.urlsafe_b64encode(crudo).decode())
    variantes.add(base64.urlsafe_b64encode(crudo).decode().rstrip("="))
    variantes |= _base64_incrustado(crudo)
    hexa = crudo.hex()
    variantes |= {hexa, hexa.upper()}
    variantes.add("".join(f"&#{ord(c)};" for c in valor))
    variantes.add("".join(f"&#x{ord(c):x};" for c in valor))
    variantes.add("".join(f"&#x{ord(c):X};" for c in valor))
    return {v for v in variantes if len(v) >= MIN_SECRETO}


class Enmascarador:
    """Registro de los valores secretos de una ejecución y operaciones de tapado total sobre cada tipo de salida."""

    def __init__(self, valores=()):
        self._variantes: set[str] = set()
        self._orden: list[str] = []
        for v in valores:
            self.registrar(v)

    def registrar(self, valor) -> bool:
        """Anota un valor como secreto. Los menores a 3 caracteres no se registran: taparían texto común."""
        if not isinstance(valor, str) or len(valor) < MIN_SECRETO:
            return False
        nuevas = _variantes(valor) - self._variantes
        if nuevas:
            self._variantes |= nuevas
            self._orden = sorted(self._variantes, key=lambda x: (-len(x), x))
        return True

    def registrar_credencial(self, credencial) -> bool:
        """Anota `usuario:clave` de una autenticación Basic: la credencial armada y la clave (su base64 viaja en la cabecera Authorization)."""
        if not isinstance(credencial, str):
            return False
        _, _, clave = credencial.partition(":")
        self.registrar(clave)
        return self.registrar(credencial)

    @property
    def cantidad(self) -> int:
        return len(self._variantes)

    def valores_conocidos(self, texto: str) -> str:
        """Solo reemplaza los valores registrados."""
        for v in self._orden:
            if v in texto:
                texto = texto.replace(v, TAPADO)
        return texto

    def texto(self, texto) -> str:
        """Mensajes, esperado y obtenido: valores conocidos, contraseñas en URL y `clave = valor` de claves sensibles."""
        texto = self.valores_conocidos(str(texto))
        texto = _RE_USUARIO_URL.sub(lambda m: f"{m.group(1)}{TAPADO}{m.group(3)}", texto)

        def clave(m):
            valor = m.group(2) if m.group(2) is not None else m.group(3) if m.group(3) is not None else m.group(4)
            if valor == TAPADO or m.string[m.end():].lstrip(" ").startswith(TAPADO):
                return m.group(0)
            comilla = '"' if m.group(2) is not None else "'" if m.group(3) is not None else ""
            return f"{m.group(1)}{comilla}{TAPADO}{comilla}"
        return _RE_CLAVE_VALOR.sub(clave, texto)

    def url(self, url) -> str:
        url = str(url)
        try:
            partes = urlsplit(url)
            netloc = partes.netloc
            if "@" in netloc:
                usuario, _, host = netloc.rpartition("@")
                netloc = f"{usuario.partition(':')[0]}{':' + TAPADO if ':' in usuario else ''}@{host}"
            consulta = "&".join(
                f"{p.partition('=')[0]}={TAPADO}" if "=" in p and clave_sensible(unquote_plus(p.partition("=")[0])) else p
                for p in partes.query.split("&")) if partes.query else ""
            url = urlunsplit((partes.scheme, netloc, partes.path, consulta, partes.fragment))
        except ValueError:
            pass
        return self.texto(url)

    def cabecera(self, nombre: str, valor) -> str:
        valor = str(valor)
        bajo = str(nombre).lower()
        if bajo in ("authorization", "proxy-authorization"):
            m = _RE_ESQUEMA_AUTH.match(valor.strip())
            return f"{m.group(1)} {TAPADO}" if m else TAPADO
        if bajo == "cookie":
            return "; ".join(f"{p.partition('=')[0].strip()}={TAPADO}" if "=" in p else TAPADO
                             for p in valor.split(";") if p.strip()) or TAPADO
        if bajo == "set-cookie":
            primero, _, atributos = valor.partition(";")
            nombre_cookie = primero.partition("=")[0].strip() if "=" in primero else ""
            return f"{nombre_cookie}={TAPADO}{';' + atributos if atributos else ''}" if nombre_cookie else TAPADO
        if cabecera_sensible(nombre):
            return TAPADO
        valor = self.valores_conocidos(valor)
        if len(valor) > MAX_VALOR_CABECERA:
            valor = valor[:MAX_VALOR_CABECERA] + "…"
        return self.url(valor) if bajo in CABECERAS_CON_URL else self.texto(valor)

    def cabeceras(self, lista) -> list[list[str]]:
        return [[str(n), self.cabecera(n, v)] for n, v in lista or []]

    def _json(self, nodo, nivel=0):
        if nivel > MAX_PROFUNDIDAD:
            return TAPADO
        if isinstance(nodo, dict):
            return {k: TAPADO if clave_sensible(k) and nodo[k] is not None else self._json(nodo[k], nivel + 1)
                    for k in nodo}
        if isinstance(nodo, list):
            return [self._json(x, nivel + 1) for x in nodo]
        return self.texto(nodo) if isinstance(nodo, str) else nodo

    def _truncar_tapando(self, texto: str, limite: int) -> str:
        """Tapa los valores conocidos sobre un tramo más largo que el límite y recién después recorta: un secreto que cruza el borde no deja su prefijo."""
        margen = max((len(v) for v in self._orden), default=0)
        tramo = texto[:limite + margen]
        tramo = self.valores_conocidos(tramo)
        if len(texto) > limite + margen:
            tramo = self._sin_prefijo_final(tramo)
        return tramo[:limite]

    def _sin_prefijo_final(self, texto: str) -> str:
        """Quita del final el prefijo (de 4 o más caracteres) de un valor conocido que quedó cortado por el tramo."""
        corte = len(texto)
        for v in self._orden:
            ventana = max(len(texto) - len(v) + 1, 0)
            pos = texto.find(v[:4], ventana)
            while pos != -1:
                if v.startswith(texto[pos:]):
                    corte = min(corte, pos)
                    break
                pos = texto.find(v[:4], pos + 1)
        return texto[:corte]

    def cuerpo(self, datos, limite: int = MAX_CUERPO_EVIDENCIA) -> tuple[str, bool]:
        """Devuelve (texto tapado, truncado). JSON y formularios se tapan por clave; el resto, primero valores conocidos sobre el texto completo y después línea por línea."""
        texto = datos.decode("utf-8", "replace") if isinstance(datos, (bytes, bytearray)) else str(datos or "")
        truncado = len(texto) > limite
        if truncado:
            texto = self._truncar_tapando(texto, limite)
        recortado = texto.strip()
        if recortado[:1] in ("{", "[") and not truncado:
            try:
                return json.dumps(self._json(json.loads(recortado)), ensure_ascii=False, indent=2), False
            except (ValueError, RecursionError):
                pass
        if recortado and "\n" not in recortado and _RE_FORMULARIO.match(recortado):
            partes = []
            for p in recortado.split("&"):
                clave, _, valor = p.partition("=")
                partes.append(f"{clave}={TAPADO}" if clave_sensible(unquote_plus(clave)) else f"{clave}={self.texto(valor)}")
            return "&".join(partes), truncado
        # Primero los valores conocidos sobre el texto completo: un secreto con saltos de línea no se puede tapar
        # línea por línea porque ninguna línea lo contiene entero.
        texto = self.valores_conocidos(texto)
        lineas = [tapar_linea_total(self.texto(linea)) for linea in texto.split("\n")]
        return "\n".join(lineas), truncado

    def evidencia(self, pedido: dict, respuesta, advertencias=()) -> dict:
        """Arma la evidencia de un paso, toda tapada.

        pedido: {metodo, url, cabeceras, cuerpo} ya con las variables sustituidas.
        respuesta: cliente.Respuesta (o None si el pedido no llegó a enviarse)."""
        cuerpo_pedido = pedido.get("cuerpo")
        salida = {"pedido": {"metodo": str(pedido.get("metodo", "")), "url": self.url(pedido.get("url", "")),
                             "cabeceras": self.cabeceras(pedido.get("cabeceras")),
                             "cuerpo": self.cuerpo(cuerpo_pedido)[0] if cuerpo_pedido else None},
                  "respuesta": None,
                  "advertencias": [self.texto(a) for a in advertencias]}
        if respuesta is not None:
            cuerpo, recortado = self.cuerpo(respuesta.cuerpo)
            salida["respuesta"] = {
                "estado": respuesta.estado, "razon": self.texto(respuesta.razon),
                "cabeceras": self.cabeceras(respuesta.cabeceras), "cuerpo": cuerpo,
                "truncado": bool(respuesta.truncado or recortado), "tiempo_ms": respuesta.tiempo_ms,
                "url_final": self.url(respuesta.url_final),
                "redirecciones": [{"estado": s["estado"], "desde": self.url(s["desde"]), "hacia": self.url(s["hacia"])}
                                  for s in respuesta.redirecciones]}
            salida["advertencias"] += [self.texto(a) for a in respuesta.advertencias]
        return salida

    def recorrer(self, valor):
        """Aplica el tapado de valores conocidos a todos los textos de una estructura (última barrera)."""
        if isinstance(valor, str):
            return self.valores_conocidos(valor)
        if isinstance(valor, dict):
            return {k: self.recorrer(v) for k, v in valor.items()}
        if isinstance(valor, (list, tuple)):
            return [self.recorrer(v) for v in valor]
        return valor
