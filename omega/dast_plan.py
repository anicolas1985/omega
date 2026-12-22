"""Plan de validación dinámica generado a partir de los hallazgos de la evaluación.

Fase 1: a partir de la línea de código de un hallazgo de reflexión (XSS) se identifica el parámetro
de entrada y se arma la comprobación que el arnés ejecuta. Sin ruta, método o codificación identificados,
el hallazgo queda «no probado» con el motivo; nunca se descarta por falta de información.

Lo que no hace todavía: inferir la ruta HTTP a partir del framework, ni generar stubs de base de datos.
"""
import re
import secrets
import urllib.parse

# Patrones de lectura de parámetros HTTP por framework: (patrón, origen). El origen decide cómo se envía
# el payload: "query" (GET, en la URL), "cuerpo" (POST, formulario) o "ruta" (parámetro de ruta, sin plan).
PATRONES_PARAMETRO = [
    (re.compile(r'\bRequest\.Query\[\s*"([^"]+)"\s*\]'), "query"),
    (re.compile(r'\bRequest\.Form\[\s*"([^"]+)"\s*\]'), "cuerpo"),
    # El lookahead descarta el acceso anidado (req.query.user.name, req.query.user[name]): el valor que llega
    # es un objeto, no un string, y probar solo `user` no reproduce esa entrada.
    (re.compile(r"req\.query\.([A-Za-z_]\w*)(?![\w.\[])"), "query"),        # Express / Koa
    (re.compile(r"req\.body\.([A-Za-z_]\w*)(?![\w.\[])"), "cuerpo"),
    (re.compile(r"req\.params\.([A-Za-z_]\w*)(?![\w.\[])"), "ruta"),
    (re.compile(r"request\.args\.get\(\s*['\"]([^'\"]+)['\"]"), "query"),     # Flask
    (re.compile(r"request\.args\[\s*['\"]([^'\"]+)['\"]\s*\]"), "query"),
    (re.compile(r"request\.form\.get\(\s*['\"]([^'\"]+)['\"]"), "cuerpo"),
    (re.compile(r"request\.form\[\s*['\"]([^'\"]+)['\"]\s*\]"), "cuerpo"),
    (re.compile(r"request\.GET\.get\(\s*['\"]([^'\"]+)['\"]"), "query"),     # Django
    (re.compile(r"request\.POST\.get\(\s*['\"]([^'\"]+)['\"]"), "cuerpo"),
    (re.compile(r"@RequestParam\(\s*(?:value\s*=\s*|name\s*=\s*)?['\"]([^'\"]+)['\"]"), "query"),  # Spring
    (re.compile(r"getParameter\(\s*['\"]([^'\"]+)['\"]\s*\)"), "query"),   # Servlet
    (re.compile(r"\$_GET\[\s*['\"]([^'\"]+)['\"]\s*\]"), "query"),         # PHP
    (re.compile(r"\$_POST\[\s*['\"]([^'\"]+)['\"]\s*\]"), "cuerpo"),
    (re.compile(r"params\[\s*:([A-Za-z_]\w*)\s*\]"), "query"),              # Rails
]

# Reglas de reflexión: el valor de entrada vuelve a la respuesta sin escapar.
PAYLOAD_XSS = "<script>omega-dast</script>"
REGLAS_XSS = re.compile(r"xss|reflected|innerHTML|dangerouslySetInnerHTML|mark-safe|\|\s*safe|autoescape", re.I)
# Reglas de dato sensible en log: se envía un canario como valor del parámetro y se confirma que queda en el log.
REGLAS_LOG = re.compile(r"log-dato-sensible|log-request-completo", re.I)


def parametros_de_linea(linea: str) -> list[tuple[str, str]]:
    """Pares (nombre, origen) de los parámetros HTTP de la línea, sin repetir."""
    vistos: list[tuple[str, str]] = []
    for patron, origen in PATRONES_PARAMETRO:
        for nombre in patron.findall(linea or ""):
            if (nombre, origen) not in vistos:
                vistos.append((nombre, origen))
    return vistos


def es_reflexion(regla: str) -> bool:
    return bool(REGLAS_XSS.search(regla or ""))


def es_log(regla: str) -> bool:
    return bool(REGLAS_LOG.search(regla or ""))


def comprobacion(hallazgo: dict, linea: str, ruta: str | None, contrato: dict | None = None,
                 canario: str | None = None) -> dict:
    """Comprobación para un hallazgo de reflexión o de dato sensible en log, o el motivo por el que no se puede armar.

    `contrato` describe la ruta: {"metodo": "GET"|"POST", "formulario": bool}. Nada se asume: un handler que
    solo acepta POST recibe 405 con un GET, y uno que solo lee JSON nunca ve un cuerpo de formulario.
    En reglas de log, `canario` es el valor enviado: se confirma si aparece en el log de la aplicación.
    """
    id_hallazgo = str(hallazgo.get("id") or hallazgo.get("rule") or "")
    regla = str(hallazgo.get("rule") or "")
    if es_log(regla):
        payload = canario or secrets.token_hex(8)
        confirma = {"en_log": payload}
    elif es_reflexion(regla):
        payload = PAYLOAD_XSS
        confirma = {"contiene": PAYLOAD_XSS}
    else:
        return {"hallazgo": id_hallazgo, "sin_plan": "regla no soportada en la fase 1"}
    parametros = parametros_de_linea(linea)
    contrato = contrato or {}
    numero = hallazgo.get("line")
    if isinstance(numero, int) and contrato.get("inicio", float("inf")) <= numero <= contrato.get("fin", -1):
        for variable, nombre, origen in contrato.get("parametros", []):
            if re.search(r"\b" + re.escape(variable) + r"\b", linea) and (nombre, origen) not in parametros:
                parametros.append((nombre, origen))
    if not parametros:
        return {"hallazgo": id_hallazgo, "sin_plan": "no se identificó el parámetro de entrada"}
    if len(parametros) > 1:
        # Probar uno solo podría dejar intacto el parámetro vulnerable: sin un plan fiable, no se descarta.
        nombres = ", ".join(n for n, _ in parametros)
        return {"hallazgo": id_hallazgo, "sin_plan": f"varios parámetros en la línea ({nombres}): no se puede comprobar cada uno"}
    if not ruta:
        return {"hallazgo": id_hallazgo, "sin_plan": "no se identificó la ruta HTTP"}
    nombre, origen = parametros[0]
    if origen == "ruta":
        return {"hallazgo": id_hallazgo, "sin_plan": "parámetro de ruta: no soportado en la fase 1"}
    metodo = (contrato or {}).get("metodo")
    if metodo not in ("GET", "POST"):
        return {"hallazgo": id_hallazgo, "sin_plan": "método HTTP de la ruta no determinado"}
    nombre_codificado = urllib.parse.quote(nombre, safe="")
    codificado = urllib.parse.quote(payload, safe="")
    if origen == "cuerpo":
        if metodo != "POST" or not (contrato or {}).get("formulario"):
            return {"hallazgo": id_hallazgo, "sin_plan": "la ruta no acepta POST con cuerpo de formulario"}
        # El valor viaja en el cuerpo del POST, como formulario; la URL queda limpia.
        return {"hallazgo": id_hallazgo, "metodo": "POST", "ruta": ruta,
                "cuerpo": nombre_codificado + "=" + codificado, "confirma": confirma}
    if metodo != "GET":
        return {"hallazgo": id_hallazgo, "sin_plan": "parámetro de consulta en una ruta que no es GET"}
    return {"hallazgo": id_hallazgo, "metodo": "GET",
            "ruta": _con_parametro(ruta, nombre_codificado, codificado), "confirma": confirma}


def _con_parametro(ruta: str, nombre_codificado: str, codificado: str) -> str:
    """Ruta con el parámetro fijado al valor dado: reemplaza sus ocurrencias (los frameworks leen el primer
    valor, así que agregar otro dejaría el original) y conserva el resto de la query tal cual."""
    base, _, query = ruta.partition("?")
    otros = [p for p in query.split("&") if p and p.split("=", 1)[0] != nombre_codificado]
    return base + "?" + "&".join(otros + [nombre_codificado + "=" + codificado])


def construir(hallazgos: list[dict], leer_linea, rutas: dict[str, str], contratos: dict[str, dict] | None = None) -> dict:
    """Plan para el arnés. `leer_linea(path, line)` devuelve el código; `rutas` mapea archivo a ruta HTTP;
    `contratos` mapea archivo a {"metodo", "formulario"} de su handler."""
    plan, sin_plan = [], []
    for h in hallazgos:
        archivo = h.get("path")
        linea = leer_linea(archivo, h.get("line"))
        resultado = comprobacion(h, linea, rutas.get(archivo), (contratos or {}).get(archivo))
        # Archivo y línea viajan con el resultado para cruzarlo con el hallazgo del informe.
        resultado = {**resultado, "archivo": archivo, "linea": h.get("line")}
        if "sin_plan" in resultado:
            sin_plan.append(resultado)
        else:
            plan.append(resultado)
    return {"hallazgos": plan, "sin_plan": sin_plan}
