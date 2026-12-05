"""Plan de validación dinámica generado a partir de los hallazgos de la evaluación.

Fase 1: a partir de la línea de código de un hallazgo de reflexión (XSS) se identifica el parámetro
de entrada y se arma la comprobación que el arnés ejecuta. Sin ruta identificada, el hallazgo queda
«no probado» con el motivo; nunca se descarta por falta de información.

Lo que no hace todavía: inferir la ruta HTTP a partir del framework, ni generar stubs de base de datos.
"""
import re

# Patrones de lectura de parámetros HTTP por framework. Cada uno captura el nombre del parámetro.
PATRONES_PARAMETRO = [
    re.compile(r"req\.(?:query|body|params)\.([A-Za-z_]\w*)"),                 # Express / Koa
    re.compile(r"request\.(?:args|form|values)\.get\(\s*['\"]([^'\"]+)['\"]"),  # Flask
    re.compile(r"request\.(?:GET|POST)\.get\(\s*['\"]([^'\"]+)['\"]"),          # Django
    re.compile(r"request\.(?:args|form)\[\s*['\"]([^'\"]+)['\"]\s*\]"),         # Flask (índice)
    re.compile(r"@RequestParam\(\s*(?:value\s*=\s*|name\s*=\s*)?['\"]([^'\"]+)['\"]"),  # Spring
    re.compile(r"getParameter\(\s*['\"]([^'\"]+)['\"]\s*\)"),                  # Servlet
    re.compile(r"\$_(?:GET|POST|REQUEST)\[\s*['\"]([^'\"]+)['\"]\s*\]"),       # PHP
    re.compile(r"params\[\s*:([A-Za-z_]\w*)\s*\]"),                            # Rails
]

# Reglas de reflexión: el valor de entrada vuelve a la respuesta sin escapar.
PAYLOAD_XSS = "<script>omega-dast</script>"
REGLAS_XSS = re.compile(r"xss|reflected|innerHTML|dangerouslySetInnerHTML|mark-safe|\|\s*safe|autoescape", re.I)


def parametros_de_linea(linea: str) -> list[str]:
    """Nombres de parámetros HTTP que aparecen en la línea de código, sin repetir."""
    vistos: list[str] = []
    for patron in PATRONES_PARAMETRO:
        for nombre in patron.findall(linea or ""):
            if nombre not in vistos:
                vistos.append(nombre)
    return vistos


def es_reflexion(regla: str) -> bool:
    return bool(REGLAS_XSS.search(regla or ""))


def comprobacion(hallazgo: dict, linea: str, ruta: str | None) -> dict:
    """Comprobación para un hallazgo de reflexión, o el motivo por el que no se puede armar."""
    id_hallazgo = str(hallazgo.get("id") or hallazgo.get("rule") or "")
    if not es_reflexion(str(hallazgo.get("rule") or "")):
        return {"hallazgo": id_hallazgo, "sin_plan": "regla no soportada en la fase 1"}
    parametros = parametros_de_linea(linea)
    if not parametros:
        return {"hallazgo": id_hallazgo, "sin_plan": "no se identificó el parámetro de entrada"}
    if not ruta:
        return {"hallazgo": id_hallazgo, "sin_plan": "no se identificó la ruta HTTP"}
    consulta = parametros[0] + "=" + PAYLOAD_XSS.replace("<", "%3C").replace(">", "%3E")
    return {"hallazgo": id_hallazgo, "metodo": "GET", "ruta": ruta + "?" + consulta,
            "confirma": {"estado": 200, "contiene": PAYLOAD_XSS}}


def construir(hallazgos: list[dict], leer_linea, rutas: dict[str, str]) -> dict:
    """Plan para el arnés. `leer_linea(path, line)` devuelve el código; `rutas` mapea archivo a ruta HTTP."""
    plan, sin_plan = [], []
    for h in hallazgos:
        linea = leer_linea(h.get("path"), h.get("line"))
        resultado = comprobacion(h, linea, rutas.get(h.get("path")))
        if "sin_plan" in resultado:
            sin_plan.append(resultado)
        else:
            plan.append(resultado)
    return {"hallazgos": plan, "sin_plan": sin_plan}
