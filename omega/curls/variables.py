"""Variables, secretos, extracciones y ejecutor de pruebas de varios pasos (secciones 5.2 a 5.5 del diseño).

`${nombre}` se reemplaza por una variable de la prueba o extraída de un paso anterior; `${SECRETO:nombre}` se pide al
almacén de secretos (una interfaz que los tests sustituyen). La sustitución es textual, de una sola pasada y ocurre
después de analizar el curl: un valor con espacios, comillas o `;` no puede sumar opciones ni operadores. Todo valor
secreto (cargado o extraído con `secreto: true`) se registra en el enmascarador y no sale en ninguna salida.
"""
from __future__ import annotations

import base64
import json
import re
import socket
import time
from urllib.parse import urlsplit

from .. import config, gate
from . import cliente, criterios
from . import limites as L
from . import marcadores
from .analizador import ErrorCurl, analizar
from .enmascarado import Enmascarador

VERSION = 1
MAX_PASOS = 10
MAX_EXTRACCIONES = 10
MAX_VARIABLES = 50
MAX_HOSTS = 20
MAX_VALOR = 4 * L.KIB
MAX_TOTAL_VARIABLES = 64 * L.KIB
SEVERIDADES = ("critica", "alta", "media", "baja", "info")
POLITICAS = ("omitir", "continuar", "abortar")

_RE_MARCA = marcadores.RE_MARCA
_RE_NOMBRE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_RE_ID = _RE_NOMBRE
_CLAVES_PRUEBA = {"version", "nombre", "descripcion", "hosts_permitidos", "permitir_tls_inseguro", "variables", "catalogo",
                  "pasos", "severidad", "bloqueante", "error_cuenta_incumplimiento"}
# Variables que OMEGA completa sola con los datos del catálogo y del escaneo en curso (o el último del repositorio):
# no se declaran en la prueba. IP, host, puerto y credenciales los escribe quien arma la prueba, dentro del curl.
DEL_CATALOGO = ("repo", "componente", "producto", "institucion")
DEL_ESCANEO = ("url", "ruta", "rama", "commit", "lenguaje", "lenguaje_sonar", "evaluacion", "fecha")
DEL_SISTEMA = DEL_CATALOGO + DEL_ESCANEO
# Errores de conexión que, con «el error cuenta como incumplimiento», pasan a ser un incumplimiento de la prueba.
ERRORES_DE_RED = ("red", "tiempo", "tls")
_CLAVES_PASO = {"id", "curl", "extraer", "criterio", "continuar_si_falla", "limpieza"}
_CLAVES_EXTRACCION = {
    "json": {"ruta"}, "regex": {"patron", "grupo", "sobre"}, "cabecera": {"nombre", "regex", "todas"},
    "cookie": {"nombre"}}
_COMUNES_EXTRACCION = {"desde", "como", "secreto", "requerida"}
_ORDEN = {"cumplida": 1, "incumplida": 2, "error": 3}


class ErrorVariable(cliente.ErrorCliente):
    """Una variable o un secreto no se pudo resolver. Se lanza antes de enviar nada."""

    def __init__(self, mensaje: str):
        super().__init__("variable", mensaje)


class ErrorExtraccion(ValueError):
    pass


class ErrorPrueba(ValueError):
    """La prueba no tiene la forma esperada. `errores` lista cada problema con su ruta."""

    def __init__(self, errores):
        self.errores = list(errores)
        super().__init__("; ".join(self.errores))


# ------------------------------------------------------------------------------------------------------------ secretos

class AlmacenSecretos:
    """Interfaz del almacén de secretos: SecretosDeBoveda en producción, SecretosEnMemoria en los tests."""

    def obtener(self, nombre: str) -> str | None:
        raise NotImplementedError


class SecretosEnMemoria(AlmacenSecretos):
    def __init__(self, valores: dict | None = None):
        self._valores = dict(valores or {})

    def obtener(self, nombre: str) -> str | None:
        return self._valores.get(nombre)


KINDS_CURL = ("header_token", "api_key", "basic_auth", "generic")


class SecretosDeBoveda(AlmacenSecretos):
    """${SECRETO:alias} desde omega-secrets.enc (bóveda del entorno, §3). Solo alias de uso curl o general y de kind header_token, api_key, basic_auth o generic."""

    def obtener(self, nombre: str) -> str | None:
        from .. import boveda
        try:
            valor, meta = boveda.valor(nombre)
        except (KeyError, ValueError, boveda.SinBoveda):
            return None  # sin bóveda o sin el alias, la prueba queda «no ejecutada» sin abrir red
        if meta["source_match"] not in ("curl", "*") or meta["kind"] not in KINDS_CURL:
            return None  # un git_token o ssh_key de la bóveda no se puede usar en un curl: se trata como faltante
        return valor


class SinSecretos(AlmacenSecretos):
    def obtener(self, nombre: str) -> str | None:
        return None


class Contexto:
    """Variables y secretos de una ejecución, con el enmascarador que recuerda cada valor secreto."""

    def __init__(self, variables: dict | None = None, almacen: AlmacenSecretos | None = None,
                 enmascarador: Enmascarador | None = None):
        self.almacen = almacen or SinSecretos()
        self.enmascarador = enmascarador or Enmascarador()
        self.variables: dict[str, str] = {}
        for nombre, valor in (variables or {}).items():
            self.definir(nombre, valor, secreto=False)

    def definir(self, nombre: str, valor: str, secreto: bool):
        if not _RE_NOMBRE.match(nombre):
            raise ErrorVariable("El nombre de la variable no es válido")
        if not isinstance(valor, str):
            raise ErrorVariable(f"El valor de «{nombre}» tiene que ser texto")
        if len(valor.encode("utf-8")) > MAX_VALOR:
            raise ErrorVariable(f"El valor de «{nombre}» supera los {MAX_VALOR // L.KIB} KiB")
        resto = sum(len(v.encode("utf-8")) for k, v in self.variables.items() if k != nombre)
        if resto + len(valor.encode("utf-8")) > MAX_TOTAL_VARIABLES:
            raise ErrorVariable(f"Las variables superan los {MAX_TOTAL_VARIABLES // L.KIB} KiB en total")
        if len(self.variables) >= MAX_VARIABLES and nombre not in self.variables:
            raise ErrorVariable(f"Hay más de {MAX_VARIABLES} variables")
        self.variables[nombre] = valor
        if secreto:
            self.enmascarador.registrar(valor)

    def sustituir(self, texto: str) -> str:
        """Reemplaza ${nombre} y ${SECRETO:nombre} en una sola pasada. Si falta alguno, falla sin devolver nada."""
        def reemplazo(m):
            nombre = m.group("secreto") or m.group("variable")
            if m.group("secreto"):
                valor = self.almacen.obtener(nombre)
                if valor is None:
                    raise ErrorVariable(f"Secreto no disponible: «{nombre}» no existe en la bóveda o no se puede usar en curls")
                if len(valor.encode("utf-8")) > MAX_VALOR:
                    raise ErrorVariable(f"El secreto «{nombre}» supera los {MAX_VALOR // L.KIB} KiB")
                self.enmascarador.registrar(valor)
                return valor
            if nombre not in self.variables:
                raise ErrorVariable(f"La variable «{nombre}» no está definida")
            return self.variables[nombre]
        return _RE_MARCA.sub(reemplazo, texto)

    def sustituir_si_puede(self, texto: str) -> str:
        """Para la evidencia: lo que no se puede resolver queda con su marca."""
        return _RE_MARCA.sub(lambda m: self._intentar(m), texto)

    def _intentar(self, m):
        try:
            return self.sustituir(m.group(0))
        except ErrorVariable:
            return m.group(0)


def usadas(texto: str) -> set[str]:
    """Nombres de las variables comunes (no secretos) que usa un texto."""
    return {m.group("variable") for m in _RE_MARCA.finditer(texto) if m.group("variable")}


def secretos_usados(texto: str) -> set[str]:
    return {m.group("secreto") for m in _RE_MARCA.finditer(texto) if m.group("secreto")}


def _textos(valor, omitir=("regex", "ruta", "patron")):
    """Todos los textos de una estructura, menos los de claves que son patrones o rutas."""
    if isinstance(valor, str):
        yield valor
    elif isinstance(valor, dict):
        for k, v in valor.items():
            if k not in omitir:
                yield from _textos(v, omitir)
    elif isinstance(valor, list):
        for v in valor:
            yield from _textos(v, omitir)


# ----------------------------------------------------------------------------------------------------------- extraer

def _como_texto(valor) -> str:
    if isinstance(valor, str):
        return valor
    return json.dumps(valor, ensure_ascii=False)


def _grupo(patron: str, texto: str, grupo, ignorar=False) -> str | None:
    comp, _ = criterios._compilar(patron, ignorar)  # noqa: SLF001
    m = criterios.buscar_regex(patron, texto, ignorar)
    if m is None:
        return None
    try:
        if grupo is None:
            grupo = 1 if comp.groups else 0
        valor = m.group(grupo)
    except IndexError:
        raise ErrorExtraccion("El grupo pedido no existe en la regex") from None
    return valor


def validar_extraccion(e, ruta: str) -> list[str]:
    errores = []
    if not isinstance(e, dict):
        return [f"{ruta}: tiene que ser un objeto"]
    desde = e.get("desde")
    if desde not in _CLAVES_EXTRACCION:
        return [f"{ruta}.desde: tiene que ser json, regex, cabecera o cookie"]
    for clave in e:
        if clave not in _COMUNES_EXTRACCION | _CLAVES_EXTRACCION[desde]:
            errores.append(f"{ruta}.{clave}: clave desconocida para una extracción «{desde}»")
    if not isinstance(e.get("como"), str) or not _RE_NOMBRE.match(e.get("como", "")):
        errores.append(f"{ruta}.como: tiene que ser un nombre [a-z][a-z0-9_]{{0,31}}")
    for clave in ("secreto", "requerida", "todas"):
        if clave in e and not isinstance(e[clave], bool):
            errores.append(f"{ruta}.{clave}: tiene que ser verdadero o falso")
    if desde == "json":
        try:
            criterios.analizar_ruta(e.get("ruta"))
        except criterios.ErrorRuta as exc:
            errores.append(f"{ruta}.ruta: {exc}")
    if desde in ("cabecera", "cookie") and not (isinstance(e.get("nombre"), str) and e["nombre"]):
        errores.append(f"{ruta}.nombre: falta")
    patron = e.get("patron") if desde == "regex" else e.get("regex")
    if desde == "regex" and not patron:
        errores.append(f"{ruta}.patron: falta")
    if patron is not None:
        error = criterios.validar_regex(patron)
        if error:
            errores.append(f"{ruta}.{'patron' if desde == 'regex' else 'regex'}: {error}")
    if desde == "regex":
        if e.get("sobre", "cuerpo") not in ("cuerpo", "cabeceras", "url"):
            errores.append(f"{ruta}.sobre: tiene que ser cuerpo, cabeceras o url")
        g = e.get("grupo", 1)
        if not ((isinstance(g, int) and not isinstance(g, bool) and g >= 0) or (isinstance(g, str) and g)):
            errores.append(f"{ruta}.grupo: tiene que ser un número o un nombre")
    return errores


def extraer(e: dict, resp) -> str | None:
    """Valor extraído de la respuesta, o None si no se encontró. Lanza ErrorExtraccion si la extracción no se puede
    hacer (cuerpo que no es JSON, regex rechazada)."""
    try:
        return _extraer(e, resp)
    except (criterios.ErrorRegex, criterios.ErrorRuta) as exc:
        raise ErrorExtraccion(str(exc)) from None


def _extraer(e: dict, resp) -> str | None:
    desde = e["desde"]
    if desde == "json":
        try:
            datos = json.loads(resp.cuerpo.decode("utf-8", "replace"))
        except ValueError:
            raise ErrorExtraccion("El cuerpo no es JSON válido") from None
        valores, _ = criterios.evaluar_ruta(datos, e["ruta"])
        return _como_texto(valores[0]) if valores else None
    if desde == "regex":
        sobre = e.get("sobre", "cuerpo")
        texto = {"cuerpo": lambda: resp.cuerpo.decode("utf-8", "replace"),
                 "cabeceras": lambda: "\n".join(f"{k}: {v}" for k, v in resp.cabeceras),
                 "url": lambda: resp.url_final}[sobre]()
        return _grupo(e["patron"], texto, e.get("grupo", 1) if "grupo" in e else None)
    if desde == "cabecera":
        valores = [v for k, v in resp.cabeceras if k.lower() == e["nombre"].lower()]
        if not valores:
            return None
        valor = ", ".join(valores) if e.get("todas") else valores[-1]
        return _grupo(e["regex"], valor, None) if e.get("regex") else valor
    valor = None
    for k, v in resp.cabeceras:
        if k.lower() == "set-cookie":
            nombre, _, resto = v.partition(";")[0].partition("=")
            if resto != "" and nombre.strip() == e["nombre"]:
                valor = resto.strip()
    return valor


# ----------------------------------------------------------------------------------------------------------- validar

def validar_prueba(prueba) -> list[str]:
    """Valida la forma de la prueba (5.5). Devuelve los errores con su ruta; vacía si es válida."""
    if not isinstance(prueba, dict):
        return ["prueba: tiene que ser un objeto"]
    errores = [f"{k}: clave desconocida" for k in prueba if k not in _CLAVES_PRUEBA]
    if prueba.get("version") != VERSION:
        errores.append(f"version: solo se soporta la versión {VERSION}")
    nombre = prueba.get("nombre")
    if not isinstance(nombre, str) or not 1 <= len(nombre) <= 120:
        errores.append("nombre: tiene que ser un texto de 1 a 120 caracteres")
    if "descripcion" in prueba and not (isinstance(prueba["descripcion"], str) and len(prueba["descripcion"]) <= 1000):
        errores.append("descripcion: tiene que ser un texto de hasta 1000 caracteres")
    hosts = prueba.get("hosts_permitidos")
    if not (isinstance(hosts, list) and 1 <= len(hosts) <= MAX_HOSTS and all(isinstance(h, str) and h.strip() for h in hosts)):
        errores.append(f"hosts_permitidos: tiene que ser una lista de 1 a {MAX_HOSTS} hosts")
    if "permitir_tls_inseguro" in prueba and not isinstance(prueba["permitir_tls_inseguro"], bool):
        errores.append("permitir_tls_inseguro: tiene que ser verdadero o falso")
    if prueba.get("severidad", "media") not in SEVERIDADES:
        errores.append("severidad: tiene que ser " + ", ".join(SEVERIDADES))
    for clave in ("bloqueante", "error_cuenta_incumplimiento"):
        if clave in prueba and not isinstance(prueba[clave], bool):
            errores.append(f"{clave}: tiene que ser verdadero o falso")
    fijas = prueba.get("variables", {})
    if not isinstance(fijas, dict) or len(fijas) > MAX_VARIABLES:
        errores.append(f"variables: tiene que ser un objeto de hasta {MAX_VARIABLES} variables")
        fijas = {}
    for k, v in fijas.items():
        if not _RE_NOMBRE.match(str(k)):
            errores.append(f"variables.{k}: el nombre tiene que ser [a-z][a-z0-9_]{{0,31}}")
        if not isinstance(v, str) or len(v.encode("utf-8")) > MAX_VALOR:
            errores.append(f"variables.{k}: tiene que ser un texto de hasta {MAX_VALOR // L.KIB} KiB")
    # «catalogo»: variables cuyo valor sale del catálogo del repositorio al ejecutar (repo, producto, ip...).
    catalogo = prueba.get("catalogo", [])
    if not (isinstance(catalogo, list) and all(isinstance(n, str) and n in fijas for n in catalogo)):
        errores.append("catalogo: tiene que ser una lista de nombres declarados en variables")
    pasos = prueba.get("pasos")
    if not (isinstance(pasos, list) and 1 <= len(pasos) <= MAX_PASOS):
        errores.append(f"pasos: tiene que ser una lista de 1 a {MAX_PASOS} pasos")
        return errores
    definidas, ids = set(fijas) | set(DEL_SISTEMA), set()
    for i, paso in enumerate(pasos):
        errores += _validar_paso(paso, f"pasos[{i}]", ids, definidas, bool(prueba.get("permitir_tls_inseguro")),
                                 hosts if isinstance(hosts, list) else [])
    return errores


def _validar_paso(paso, ruta, ids, definidas, tls, hosts) -> list[str]:
    if not isinstance(paso, dict):
        return [f"{ruta}: tiene que ser un objeto"]
    errores = [f"{ruta}.{k}: clave desconocida" for k in paso if k not in _CLAVES_PASO]
    pid = paso.get("id")
    if not isinstance(pid, str) or not _RE_ID.match(pid):
        errores.append(f"{ruta}.id: tiene que ser [a-z][a-z0-9_]{{0,31}}")
    elif pid in ids:
        errores.append(f"{ruta}.id: «{pid}» está repetido")
    ids.add(pid)
    if paso.get("continuar_si_falla", "omitir") not in POLITICAS:
        errores.append(f"{ruta}.continuar_si_falla: tiene que ser " + ", ".join(POLITICAS))
    if "limpieza" in paso and not isinstance(paso["limpieza"], bool):
        errores.append(f"{ruta}.limpieza: tiene que ser verdadero o falso")
    curl = paso.get("curl")
    if not isinstance(curl, str):
        errores.append(f"{ruta}.curl: falta el comando")
        curl = ""
    else:
        try:
            pedidos = analizar(curl, permitir_tls_inseguro=tls)["pedidos"]
            if len(pedidos) != 1:
                errores.append(f"{ruta}.curl: cada paso lleva un solo comando curl")
            for pedido in pedidos:
                esquema = urlsplit(pedido["url"]).scheme
                for n, v in pedido["cabeceras"]:
                    if n.lower() == "host" and not cliente.host_cabecera_permitido(v, esquema, hosts):
                        errores.append(f"{ruta}.curl: la cabecera Host «{v}» no está en hosts_permitidos")
        except ErrorCurl as exc:
            errores.append(f"{ruta}.curl: {exc}")
    extracciones = paso.get("extraer", [])
    if not isinstance(extracciones, list) or len(extracciones) > MAX_EXTRACCIONES:
        errores.append(f"{ruta}.extraer: tiene que ser una lista de hasta {MAX_EXTRACCIONES} extracciones")
        extracciones = []
    nuevas = set()
    for k, e in enumerate(extracciones):
        errores += validar_extraccion(e, f"{ruta}.extraer[{k}]")
        if isinstance(e, dict) and isinstance(e.get("como"), str):
            if e["como"] in definidas and e["como"] not in nuevas:
                errores.append(f"{ruta}.extraer[{k}].como: «{e['como']}» ya existe como variable")
            nuevas.add(e["como"])
    criterio = paso.get("criterio")
    if criterio is not None:
        errores += criterios.validar(criterio, f"{ruta}.criterio")
    textos = [curl] + list(_textos(criterio)) if criterio is not None else [curl]
    for t in textos[1:]:
        for malo in marcadores.invalidos(t) if isinstance(t, str) else []:
            errores.append(f"{ruta}.criterio: " + marcadores.MENSAJE.format(malo=malo))
    for nombre in sorted(set().union(*(usadas(t) for t in textos))):
        if nombre not in definidas:
            errores.append(f"{ruta}: la variable «{nombre}» no está definida (ni en variables ni en un paso anterior)")
    definidas |= nuevas
    return errores


def secretos_requeridos(prueba: dict) -> set[str]:
    """Nombres de los ${SECRETO:...} que usa la prueba, para avisar cuáles faltan cargar."""
    nombres = set()
    pasos = prueba.get("pasos") if isinstance(prueba, dict) else None
    for paso in pasos if isinstance(pasos, list) else []:
        if not isinstance(paso, dict):  # datos de una versión vieja: se ignora el paso, no se rompe el listado
            continue
        for t in [paso.get("curl", "")] + list(_textos(paso.get("criterio"))):
            nombres |= secretos_usados(t) if isinstance(t, str) else set()
    return nombres


# ---------------------------------------------------------------------------------------------------------- ejecutar

def _pedido_enviado(pedido: dict, ctx: Contexto) -> dict:
    s = ctx.sustituir_si_puede
    cabeceras = [(n, s(str(v))) for n, v in pedido.get("cabeceras") or []]
    for n, v in cabeceras:
        if n.lower() in ("authorization", "proxy-authorization") and " " in v.strip():
            ctx.enmascarador.registrar(v.strip().partition(" ")[2].strip())
    auth = pedido.get("auth_basica")
    if auth and not any(n.lower() == "authorization" for n, _ in cabeceras):
        credencial = s(f"{auth.get('usuario', '')}:{auth.get('clave', '')}")
        ctx.enmascarador.registrar_credencial(credencial)
        cabeceras.append(("Authorization", "Basic " + base64.b64encode(credencial.encode()).decode()))
    cuerpo = pedido.get("cuerpo")
    return {"metodo": pedido.get("metodo", "GET"), "url": s(pedido.get("url", "")), "cabeceras": cabeceras,
            "cuerpo": s(cuerpo.get("texto", "")) if cuerpo else None}


def _peor(estados) -> str:
    ejecutados = [e for e in estados if e in _ORDEN]
    return max(ejecutados, key=_ORDEN.get) if ejecutados else "no_ejecutada"


def _sin_puerto(h: str) -> str:
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def entrada_gate(pedido: dict, hosts_permitidos) -> dict:
    """Entrada de policies/omega_gate.rego para un paso (kind "probe"), antes de sustituir secretos."""
    partes = urlsplit(pedido.get("url") or "")
    host = (partes.hostname or "").lower().rstrip(".")  # el mismo host que usa cliente._partes
    try:
        ips = sorted({ai[4][0] for ai in socket.getaddrinfo(partes.hostname or "", partes.port or 443,
                                                           type=socket.SOCK_STREAM)})
    except (OSError, UnicodeError, ValueError):
        ips = []  # sin resolución el cliente falla igual; la política juzga el resto
    cabeceras = [{"name": str(n), "redacted": "${" in str(v)} for n, v in pedido.get("cabeceras") or []]
    if pedido.get("auth_basica"):
        a = pedido["auth_basica"]
        cabeceras.append({"name": "Authorization", "redacted": "${" in f"{a.get('usuario', '')}{a.get('clave', '')}"})
    return {"kind": "probe", "url": pedido.get("url") or "", "host": host, "resolved_ips": ips,
            "allowlist": [_sin_puerto(h) for h in hosts_permitidos],
            "internal_hosts": [_sin_puerto(h) for h in (*config.DESTINOS_INTERNOS, config.GITLAB_HOST) if h],
            "timeout_s": pedido.get("tiempo_maximo_s") or L.PASO_DEFECTO_S, "headers": cabeceras}


def _con_gate(pedido, hosts_permitidos, **kw):
    """cliente.ejecutar precedido por el gate OPA (especificación v1, §6). Rechazo o falla de OPA: no sale el pedido."""
    try:
        motivos = gate.evaluar(entrada_gate(pedido, hosts_permitidos))
    except gate.ErrorGate as exc:
        raise cliente.ErrorCliente("politica", str(exc)) from None
    if motivos:
        raise cliente.ErrorCliente("politica", "Gate OPA: " + "; ".join(motivos))
    return cliente.ejecutar(pedido, hosts_permitidos, **kw)


def contar_errores_de_red(prueba: dict, resultado: dict) -> None:
    """«El error cuenta como incumplimiento»: un paso que no pudo conectar, agotó el tiempo o falló el TLS pasa a
    «incumplida» (con `error_contado`) y la prueba también. Sin la opción, el error queda como «no ejecutada» informativa."""
    if not prueba.get("error_cuenta_incumplimiento"):
        return
    contados = False
    for p in resultado["pasos"]:
        if p["estado"] == "error" and p.get("error_tipo") in ERRORES_DE_RED:
            p["estado"], p["error_contado"], contados = "incumplida", True, True
    if contados:
        resultado["estado"] = "incumplida"


def ejecutar_prueba(prueba: dict, *, secretos=None, hosts_globales=None, ejecutar_pedido=None,
                    reloj=time.monotonic) -> dict:
    """Ejecuta una prueba de uno o varios pasos y devuelve el resultado, con todo lo sensible tapado.

    secretos: AlmacenSecretos (o un dict nombre -> valor). hosts_globales: lista global de hosts permitidos.
    ejecutar_pedido: reemplazo de cliente.ejecutar (para tests). Lanza ErrorPrueba si la prueba no es válida.
    Resultado: {estado, pasos[{id, estado, motivo, http_estado, duracion_ms, aserciones, extraidas, advertencias,
    evidencia}], advertencias}. Estados de paso: cumplida, incumplida, error u omitido."""
    errores = validar_prueba(prueba)
    if errores:
        raise ErrorPrueba(errores)
    ejecutar_pedido = ejecutar_pedido or _con_gate
    if isinstance(secretos, dict):
        secretos = SecretosEnMemoria(secretos)
    ctx = Contexto(prueba.get("variables"), secretos)
    enm = ctx.enmascarador
    tls = bool(prueba.get("permitir_tls_inseguro"))
    inicio = reloj()
    pasos_resultado, perdidas, abortado = [], set(), False
    for paso in prueba["pasos"]:
        r = {"id": paso["id"], "estado": "omitido", "motivo": "", "http_estado": None, "duracion_ms": 0,
             "aserciones": None, "extraidas": [], "advertencias": [], "evidencia": None, "error_tipo": ""}
        pasos_resultado.append(r)
        politica = paso.get("continuar_si_falla", "omitir")
        extrae = {e["como"] for e in paso.get("extraer", [])}
        textos = [paso["curl"]] + list(_textos(paso.get("criterio")))
        necesita = set().union(*(usadas(t) for t in textos))
        if abortado and not paso.get("limpieza"):
            r["motivo"] = "Un paso anterior abortó la prueba"
            continue
        if reloj() - inicio > L.PRUEBA_MAX_S:
            r["motivo"] = f"Se agotó el tiempo total de la prueba ({L.PRUEBA_MAX_S} s)"
            r["estado"] = "error"
            perdidas |= extrae
            continue
        faltan = sorted(necesita & perdidas) or (sorted(necesita - set(ctx.variables)) if abortado else [])
        if faltan:
            r["motivo"] = "Depende de " + ", ".join(f"«{n}»" for n in faltan) + ", que no se obtuvo en un paso anterior"
            perdidas |= extrae
            continue
        r["estado"] = "cumplida"
        t0 = reloj()
        resp, pedido, falla = None, None, ""
        try:
            analisis = analizar(paso["curl"], permitir_tls_inseguro=tls)
            pedido = analisis["pedidos"][0]
            r["advertencias"] = [f"{a['opcion']}: {a['mensaje']}" for a in analisis["advertencias"]]
            resp = ejecutar_pedido(pedido, prueba["hosts_permitidos"], hosts_globales=hosts_globales,
                                   permitir_tls_inseguro=tls, sustituir=ctx.sustituir)
            r["http_estado"] = resp.estado
        except (ErrorCurl, cliente.ErrorCliente) as exc:
            r["estado"], falla = "error", getattr(exc, "mensaje", str(exc))
            r["error_tipo"] = getattr(exc, "codigo", "")
        extraidas = {}
        for e in paso.get("extraer", []) if resp is not None else []:
            try:
                valor = extraer(e, resp)
                motivo = f"No se encontró el valor de «{e['como']}» en la respuesta"
            except ErrorExtraccion as exc:
                valor, motivo = None, f"No se pudo extraer «{e['como']}»: {exc}"
            if valor is None:
                if e.get("requerida", True):
                    r["estado"], falla = "error", falla or motivo
                continue
            secreto = e.get("secreto", True)
            if secreto:
                enm.registrar(valor)
            extraidas[e["como"]] = (valor, secreto)
        if resp is not None and paso.get("criterio") is not None and r["estado"] != "error":
            r["aserciones"] = criterios.evaluar(paso["criterio"], resp, sustituir=ctx.sustituir_si_puede,
                                                tapar=enm.texto)
            if not r["aserciones"]["cumplida"]:
                r["estado"] = "incumplida"
                falla = "No se cumplió el criterio: " + (r["aserciones"]["motivo"] or r["aserciones"]["descripcion"])
        fallo = r["estado"] != "cumplida"
        if fallo and politica == "omitir":
            perdidas |= extrae
        else:
            for nombre, (valor, secreto) in extraidas.items():
                try:
                    ctx.definir(nombre, valor, secreto)
                except ErrorVariable as exc:
                    r["estado"], falla, fallo = "error", falla or exc.mensaje, True
                    perdidas.add(nombre)
                    continue
                r["extraidas"].append(nombre)
                perdidas.discard(nombre)
        r["duracion_ms"] = int((reloj() - t0) * 1000)
        r["motivo"] = falla
        if pedido is not None:
            r["evidencia"] = enm.evidencia(_pedido_enviado(pedido, ctx), resp, r["advertencias"])
        if fallo and politica == "abortar":
            abortado = True
    avisos = []
    for p in pasos_resultado:
        for a in (p["evidencia"] or {}).get("advertencias", []):
            if a not in avisos:
                avisos.append(a)
    resultado = {"estado": _peor(p["estado"] for p in pasos_resultado), "pasos": pasos_resultado,
                 "advertencias": avisos}
    contar_errores_de_red(prueba, resultado)
    # Última barrera: ningún texto del resultado conserva un valor secreto conocido.
    return enm.recorrer(resultado)
