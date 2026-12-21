"""Criterios de aceptación de las pruebas curl (secciones 5.1 y 5.5 de docs/curls-adhoc-diseno.md).

Un criterio es un objeto JSON declarativo: no hay eval, ni expresiones, ni código. Este módulo valida la forma del
criterio (rechaza claves desconocidas con la ruta del error), lo evalúa contra una `cliente.Respuesta` y devuelve, por
cada aserción, qué se esperaba y qué se obtuvo. También ofrece las rutas JSON y las regex acotadas que reutilizan las
extracciones de variables.py.
"""
from __future__ import annotations

import functools
import json
import re
import signal
import threading
from urllib.parse import urljoin, urlsplit

from . import limites as L
from .enmascarado import TAPADO, cabecera_sensible, clave_sensible

MAX_NIVELES = 3
MAX_ASERCIONES = 50
MAX_TEXTO_RESULTADO = 200
MAX_NODOS_RUTA = 1000
REGEX_MAX_PATRON = 200
REGEX_MAX_TEXTO = 64 * L.KIB
REGEX_MAX_SEGUNDOS = 0.2
REGEX_MAX_ILIMITADOS = 3
# Fuera del hilo principal no hay forma de cortar una regex en curso (sre no suelta el GIL ni mira otra cosa que
# señales), así que el tamaño del texto se acota según cuántos cuantificadores ilimitados tiene el patrón.
REGEX_TEXTO_EN_HILO = {0: 64 * L.KIB, 1: 8 * L.KIB, 2: 512, 3: 128}


class ErrorCriterio(ValueError):
    """El criterio no tiene la forma esperada. `errores` lista cada problema con su ruta."""

    def __init__(self, errores):
        self.errores = list(errores)
        super().__init__("; ".join(self.errores))


class ErrorRegex(ValueError):
    pass


class ErrorRuta(ValueError):
    pass


# ----------------------------------------------------------------------------------------------------- regex acotadas

_RE_CUANTIFICADOR = re.compile(r"\{(\d*)(,?)(\d*)\}")


def _revisar_patron(patron: str) -> int:
    """Rechaza lo que puede disparar un backtracking exponencial y devuelve la cantidad de cuantificadores ilimitados."""
    if not isinstance(patron, str) or not patron:
        raise ErrorRegex("El patrón de la regex está vacío")
    if len(patron) > REGEX_MAX_PATRON:
        raise ErrorRegex(f"El patrón de la regex supera los {REGEX_MAX_PATRON} caracteres")
    pila, ilimitados, ultimo = [], 0, None
    i, n = 0, len(patron)
    while i < n:
        c = patron[i]
        if c == "\\":
            sig = patron[i + 1:i + 2]
            if sig.isdigit() and sig != "0":
                raise ErrorRegex("La regex no puede usar referencias hacia atrás")
            i, ultimo = i + 2, ("otro",)
        elif c == "[":
            j = i + 1
            if patron[j:j + 1] == "^":
                j += 1
            if patron[j:j + 1] == "]":
                j += 1
            while j < n and patron[j] != "]":
                j += 2 if patron[j] == "\\" else 1
            i, ultimo = j + 1, ("otro",)
        elif c == "(":
            resto = patron[i:]
            if resto.startswith(("(?P=", "(?(")):
                raise ErrorRegex("La regex no puede usar referencias hacia atrás ni condicionales")
            pila.append({"cuant": False, "alt": False})
            ultimo = None
            i += 1
            if patron[i:i + 1] == "?":
                resto = patron[i + 1:]
                if resto.startswith("P<"):
                    i += resto.find(">") + 2
                elif resto.startswith(("<=", "<!")):
                    i += 3
                elif resto.startswith((":", "=", "!")):
                    i += 2
                elif resto.startswith("#"):
                    pila.pop()
                    i += resto.find(")") + 2 if ")" in resto else n
                else:
                    # flags: (?i) vale para todo el patrón y no abre grupo; (?i:...) sí
                    fin = min([p for p in (resto.find(":"), resto.find(")")) if p >= 0] or [len(resto)])
                    if resto[fin:fin + 1] != ":":
                        pila.pop()
                    i += fin + 2
        elif c == ")":
            if not pila:
                break
            info = pila.pop()
            if pila:
                pila[-1]["cuant"] |= info["cuant"]
                pila[-1]["alt"] |= info["alt"]
            ultimo = ("grupo", info)
            i += 1
        elif c == "|":
            if pila:
                pila[-1]["alt"] = True
            ultimo = None
            i += 1
        elif c in "*+?" or (c == "{" and _RE_CUANTIFICADOR.match(patron, i)):
            if c == "{":
                m = _RE_CUANTIFICADOR.match(patron, i)
                minimo, coma, maximo = m.groups()
                largo = len(m.group(0))
                ilim = bool(coma) and not maximo
                tope = int(maximo or minimo or 0)
                if tope > 1000 or (minimo and int(minimo) > 1000):
                    raise ErrorRegex("La regex tiene una repetición demasiado grande")
                repite = ilim or tope > 1
            else:
                largo = 1
                ilim = c in "*+"
                repite = ilim
            if repite and ultimo and ultimo[0] == "grupo" and (ultimo[1]["cuant"] or ultimo[1]["alt"]):
                raise ErrorRegex("La regex tiene cuantificadores anidados o alternativas repetidas (riesgo de "
                                 "backtracking exponencial)")
            if repite and pila:
                pila[-1]["cuant"] = True
            if ilim:
                ilimitados += 1
            i += largo
            if patron[i:i + 1] in ("?", "+"):  # perezoso o posesivo
                i += 1
            ultimo = ("otro",)
        else:
            i, ultimo = i + 1, ("otro",)
    if ilimitados > REGEX_MAX_ILIMITADOS:
        raise ErrorRegex(f"La regex tiene más de {REGEX_MAX_ILIMITADOS} cuantificadores ilimitados (*, + o {{n,}})")
    return ilimitados


@functools.lru_cache(maxsize=256)
def _compilar(patron: str, ignorar: bool):
    ilimitados = _revisar_patron(patron)
    try:
        return re.compile(patron, re.IGNORECASE if ignorar else 0), ilimitados
    except re.error as exc:
        raise ErrorRegex(f"La regex no es válida: {exc}") from None
    except RecursionError:
        raise ErrorRegex("La regex es demasiado compleja") from None


class _Vencio(Exception):
    pass


def _alarma(*_):
    raise _Vencio()


def buscar_regex(patron: str, texto: str, ignorar_mayusculas: bool = False):
    """re.search con defensas en capas. Devuelve el Match o None; lanza ErrorRegex si el patrón no se acepta o si la
    búsqueda es demasiado costosa."""
    comp, ilimitados = _compilar(patron, bool(ignorar_mayusculas))
    texto = texto[:REGEX_MAX_TEXTO]
    en_principal = threading.current_thread() is threading.main_thread() and hasattr(signal, "setitimer")
    if not en_principal:
        if len(texto) > REGEX_TEXTO_EN_HILO[min(ilimitados, 3)]:
            raise ErrorRegex("regex demasiado costosa para este tamaño de texto")
        return comp.search(texto)
    previo = signal.signal(signal.SIGALRM, _alarma)
    signal.setitimer(signal.ITIMER_REAL, REGEX_MAX_SEGUNDOS)
    try:
        return comp.search(texto)
    except _Vencio:
        raise ErrorRegex("regex demasiado costosa") from None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previo if previo is not None else signal.SIG_DFL)


def validar_regex(patron) -> str | None:
    """Mensaje de error si el patrón no se acepta, o None."""
    try:
        _compilar(patron, False)
    except ErrorRegex as exc:
        return str(exc)
    except TypeError:
        return "El patrón de la regex tiene que ser texto"
    return None


# --------------------------------------------------------------------------------------------------------- rutas JSON

_RE_FILTRO = re.compile(r"^\?\(\s*@((?:\.[A-Za-z0-9_\-]+)+)\s*(==|!=|<=|>=|<|>)\s*(.+?)\s*\)$", re.S)
_RE_NUMERO = re.compile(r"^-?\d+(?:\.\d+)?$")
_RE_NOMBRE_RUTA = re.compile(r"[A-Za-z0-9_\-]+")


def _literal(texto: str):
    if texto in ("true", "false", "null"):
        return {"true": True, "false": False, "null": None}[texto]
    if _RE_NUMERO.match(texto):
        return float(texto) if "." in texto else int(texto)
    if len(texto) >= 2 and texto[0] == texto[-1] and texto[0] in "\"'":
        return _desescapar(texto[1:-1])
    raise ErrorRuta("El filtro compara con un literal inválido (usá número, texto entre comillas, true, false o null)")


def _desescapar(texto: str) -> str:
    return re.sub(r"\\(.)", r"\1", texto)


@functools.lru_cache(maxsize=256)
def analizar_ruta(ruta: str) -> tuple:
    """Convierte la ruta en segmentos: ('clave', s), ('indice', n), ('todos',), ('filtro', claves, op, literal)."""
    if not isinstance(ruta, str) or not ruta.startswith("$"):
        raise ErrorRuta("La ruta JSON tiene que empezar con $")
    if len(ruta) > 200:
        raise ErrorRuta("La ruta JSON supera los 200 caracteres")
    segmentos, i, n = [], 1, len(ruta)
    while i < n:
        c = ruta[i]
        if c == ".":
            if ruta[i + 1:i + 2] == "*":
                segmentos.append(("todos",))
                i += 2
                continue
            m = _RE_NOMBRE_RUTA.match(ruta, i + 1)
            if not m:
                raise ErrorRuta(f"La ruta JSON tiene un nombre inválido en la posición {i + 1}")
            segmentos.append(("clave", m.group(0)))
            i = m.end()
        elif c == "[":
            j, comilla = i + 1, ""
            while j < n:
                if comilla:
                    if ruta[j] == "\\":
                        j += 1
                    elif ruta[j] == comilla:
                        comilla = ""
                elif ruta[j] in "\"'":
                    comilla = ruta[j]
                elif ruta[j] == "]":
                    break
                j += 1
            if j >= n:
                raise ErrorRuta("La ruta JSON tiene un corchete sin cerrar")
            dentro = ruta[i + 1:j].strip()
            i = j + 1
            if dentro == "*":
                segmentos.append(("todos",))
            elif re.fullmatch(r"-?\d+", dentro):
                segmentos.append(("indice", int(dentro)))
            elif len(dentro) >= 2 and dentro[0] == dentro[-1] and dentro[0] in "\"'":
                segmentos.append(("clave", _desescapar(dentro[1:-1])))
            else:
                m = _RE_FILTRO.match(dentro)
                if not m:
                    raise ErrorRuta("La ruta JSON tiene un filtro que no se entiende; la forma es "
                                    "[?(@.clave == valor)] con un solo operador")
                segmentos.append(("filtro", tuple(m.group(1)[1:].split(".")), m.group(2), _literal(m.group(3))))
        else:
            raise ErrorRuta(f"La ruta JSON tiene un carácter inesperado en la posición {i}")
    return tuple(segmentos)


def _numero(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def comparar(a, op: str, b) -> bool:
    """Igualdad y orden sin mezclar tipos (un booleano no es un número y un número no es un texto)."""
    if op in ("==", "!="):
        igual = (_numero(a) and _numero(b) and a == b) or (type(a) is type(b) and a == b)
        return igual if op == "==" else not igual
    if _numero(a) and _numero(b) or isinstance(a, str) and isinstance(b, str):
        return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
    return False


def evaluar_ruta(datos, ruta: str):
    """Devuelve (valores, multiple). `multiple` es verdadero si la ruta usó [*] o un filtro."""
    segmentos = analizar_ruta(ruta)
    nodos, multiple, visitados = [datos], False, 0
    for seg in segmentos:
        siguientes = []
        for nodo in nodos:
            visitados += 1
            if visitados > MAX_NODOS_RUTA:
                raise ErrorRuta(f"La ruta JSON visitó más de {MAX_NODOS_RUTA} nodos")
            if seg[0] == "clave" and isinstance(nodo, dict) and seg[1] in nodo:
                siguientes.append(nodo[seg[1]])
            elif seg[0] == "indice" and isinstance(nodo, list) and -len(nodo) <= seg[1] < len(nodo):
                siguientes.append(nodo[seg[1]])
            elif seg[0] == "todos":
                multiple = True
                siguientes.extend(nodo if isinstance(nodo, list) else nodo.values() if isinstance(nodo, dict) else [])
            elif seg[0] == "filtro":
                multiple = True
                for elem in nodo if isinstance(nodo, list) else []:
                    visitados += 1
                    valor = elem
                    for clave in seg[1]:
                        valor = valor.get(clave, _FALTA) if isinstance(valor, dict) else _FALTA
                    if valor is not _FALTA and comparar(valor, seg[2], seg[3]):
                        siguientes.append(elem)
        nodos = siguientes
        if len(nodos) > MAX_NODOS_RUTA:
            raise ErrorRuta(f"La ruta JSON produjo más de {MAX_NODOS_RUTA} nodos")
    return nodos, multiple


_FALTA = object()


# ------------------------------------------------------------------------------------------------------- validación

_COMUNES = {"tipo", "descripcion", "negar"}
_OPS_JSON = ("igual", "distinto", "mayor", "mayor_igual", "menor", "menor_igual", "existe", "es", "longitud",
             "contiene", "regex")
_TIPOS_JSON = ("cadena", "numero", "entero", "booleano", "nulo", "objeto", "lista")
# tipo -> (claves propias, claves de las que hay que dar exactamente una, claves obligatorias)
_FORMAS = {
    "estado": ({"igual", "en", "entre", "clase"}, {"igual", "en", "entre", "clase"}, set()),
    "cabecera_presente": ({"nombre"}, set(), {"nombre"}),
    "cabecera_ausente": ({"nombre"}, set(), {"nombre"}),
    "cabecera_valor": ({"nombre", "igual", "contiene", "regex", "distinguir_mayusculas"},
                       {"igual", "contiene", "regex"}, {"nombre"}),
    "cuerpo": ({"contiene", "no_contiene", "igual", "regex", "distinguir_mayusculas"},
               {"contiene", "no_contiene", "igual", "regex"}, set()),
    "json": ({"ruta", "cualquiera"} | set(_OPS_JSON), set(_OPS_JSON), {"ruta"}),
    "tiempo_maximo": ({"ms"}, set(), {"ms"}),
    "tamano_maximo": ({"bytes"}, set(), {"bytes"}),
    "redireccion": ({"destino", "host", "estado"}, {"destino", "host"}, set()),
    "todas": ({"de"}, set(), {"de"}),
    "alguna": ({"de"}, set(), {"de"}),
    "ninguna": ({"de"}, set(), {"de"}),
}
COMBINADORES = ("todas", "alguna", "ninguna")


def _entero(v, minimo=None, maximo=None) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and (minimo is None or v >= minimo) \
        and (maximo is None or v <= maximo)


def _validar_valor(ruta, tipo, clave, valor, errores):
    def mal(msg):
        errores.append(f"{ruta}.{clave}: {msg}")
    if clave in ("negar", "cualquiera", "distinguir_mayusculas", "existe") and not isinstance(valor, bool):
        mal("tiene que ser verdadero o falso")
    elif clave == "contiene" and tipo == "json":
        pass
    elif clave in ("descripcion", "nombre", "contiene", "no_contiene", "destino", "host") and not isinstance(valor, str):
        mal("tiene que ser texto")
    elif clave in ("descripcion",) and len(valor) > 300:
        mal("supera los 300 caracteres")
    elif clave == "igual" and tipo == "estado" and not _entero(valor, 100, 599):
        mal("tiene que ser un código HTTP entre 100 y 599")
    elif clave == "igual" and tipo in ("cabecera_valor", "cuerpo") and not isinstance(valor, str):
        mal("tiene que ser texto")
    elif clave == "en" and not (isinstance(valor, list) and valor and len(valor) <= 20
                                and all(_entero(x, 100, 599) for x in valor)):
        mal("tiene que ser una lista de 1 a 20 códigos HTTP")
    elif clave == "entre" and not (isinstance(valor, list) and len(valor) == 2
                                   and all(_entero(x, 100, 599) for x in valor) and valor[0] <= valor[1]):
        mal("tiene que ser [mínimo, máximo] con códigos HTTP")
    elif clave == "clase":
        clases = valor if isinstance(valor, list) else [valor]
        if not clases or not all(isinstance(x, str) and re.fullmatch(r"[1-5]xx", x) for x in clases):
            mal("tiene que ser 1xx a 5xx (o una lista)")
    elif clave == "regex":
        error = validar_regex(valor)
        if error:
            mal(error)
    elif clave == "ruta":
        try:
            analizar_ruta(valor)
        except ErrorRuta as exc:
            mal(str(exc))
    elif clave == "es" and valor not in _TIPOS_JSON:
        mal("tiene que ser uno de " + ", ".join(_TIPOS_JSON))
    elif clave == "longitud" and not (_entero(valor, 0) or (isinstance(valor, dict) and valor
                                                            and set(valor) <= {"mayor", "menor"}
                                                            and all(_entero(x, 0) for x in valor.values()))):
        mal("tiene que ser un entero o {\"mayor\": n, \"menor\": n}")
    elif clave in ("mayor", "mayor_igual", "menor", "menor_igual") and not _numero(valor):
        mal("tiene que ser un número")
    elif clave in ("ms", "bytes") and not (_numero(valor) and valor >= 0):
        mal("tiene que ser un número mayor o igual a cero")
    elif clave == "estado" and not _entero(valor, 100, 599):
        mal("tiene que ser un código HTTP entre 100 y 599")


def _validar(a, ruta, nivel, cuenta, errores):
    cuenta[0] += 1
    if cuenta[0] == MAX_ASERCIONES + 1:
        errores.append(f"{ruta}: el criterio supera las {MAX_ASERCIONES} aserciones")
    if not isinstance(a, dict):
        errores.append(f"{ruta}: tiene que ser un objeto")
        return
    tipo = a.get("tipo")
    if tipo not in _FORMAS:
        errores.append(f"{ruta}.tipo: tiene que ser uno de " + ", ".join(sorted(_FORMAS)))
        return
    propias, uno_de, obligatorias = _FORMAS[tipo]
    for clave in a:
        if clave not in _COMUNES | propias:
            errores.append(f"{ruta}.{clave}: clave desconocida para una aserción «{tipo}»")
    for clave in obligatorias:
        if clave not in a:
            errores.append(f"{ruta}.{clave}: falta")
    if uno_de and sum(1 for k in uno_de if k in a) != 1:
        errores.append(f"{ruta}: tiene que llevar exactamente una de " + ", ".join(sorted(uno_de)))
    for clave, valor in a.items():
        if clave in _COMUNES | propias and clave not in ("tipo", "de"):
            _validar_valor(ruta, tipo, clave, valor, errores)
    if tipo in COMBINADORES and "de" in a:
        hijos = a["de"]
        if not isinstance(hijos, list) or not hijos:
            errores.append(f"{ruta}.de: tiene que ser una lista con al menos una aserción")
        elif nivel > MAX_NIVELES:
            errores.append(f"{ruta}: los combinadores se anidan hasta {MAX_NIVELES} niveles")
        else:
            for k, hijo in enumerate(hijos):
                if cuenta[0] > MAX_ASERCIONES:
                    break
                _validar(hijo, f"{ruta}.de[{k}]", nivel + 1, cuenta, errores)


def validar(criterio, ruta: str = "criterio") -> list[str]:
    """Lista de errores (vacía si el criterio es válido)."""
    errores: list[str] = []
    _validar(criterio, ruta, 1, [0], errores)
    return errores


# ------------------------------------------------------------------------------------------------------- evaluación

def _cortar(texto, tapar) -> str:
    texto = tapar(str(texto)) if tapar else str(texto)
    return texto if len(texto) <= MAX_TEXTO_RESULTADO else texto[:MAX_TEXTO_RESULTADO - 1] + "…"


def _ruta_sensible(ruta: str) -> bool:
    """Una ruta JSON que pasa por un campo sensible (`$.data.token`, `$..password`): su valor no se muestra."""
    return any(clave_sensible(t) for t in re.findall(r"\w+", str(ruta)))


def _mostrar(valor) -> str:
    try:
        return json.dumps(valor, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return str(valor)


def _cabeceras(resp, nombre: str) -> list[str]:
    nombre = nombre.lower()
    return [v for k, v in resp.cabeceras if k.lower() == nombre]


def _texto_cuerpo(resp) -> str:
    return resp.cuerpo.decode("utf-8", "replace")


def _cumple_texto(valor: str, a: dict, sensible: bool):
    """Aplica igual, contiene, no_contiene o regex. Devuelve (cumplida, esperado, motivo_si_falla)."""
    cmp_v = valor if sensible else valor.lower()
    for clave in ("igual", "contiene", "no_contiene"):
        if clave in a:
            buscado = a[clave] if sensible else a[clave].lower()
            ok = {"igual": cmp_v == buscado, "contiene": buscado in cmp_v, "no_contiene": buscado not in cmp_v}[clave]
            etiqueta = {"igual": "igual a", "contiene": "contiene", "no_contiene": "no contiene"}[clave]
            return ok, f"{etiqueta} {_mostrar(a[clave])}"
    try:
        return buscar_regex(a["regex"], valor, not sensible) is not None, f"coincide con la regex {a['regex']}"
    except ErrorRegex as exc:
        return None, f"coincide con la regex {a['regex']} ({exc})"


def _tipo_json(v) -> str:
    if v is None:
        return "nulo"
    if isinstance(v, bool):
        return "booleano"
    if isinstance(v, int):
        return "entero"
    if isinstance(v, float):
        return "numero"
    return {str: "cadena", list: "lista", dict: "objeto"}.get(type(v), "desconocido")


def _cumple_json(v, a: dict):
    """Evalúa la operación de una aserción json sobre un valor. Devuelve (cumplida, esperado)."""
    if "igual" in a:
        return comparar(v, "==", a["igual"]), f"igual a {_mostrar(a['igual'])}"
    if "distinto" in a:
        return comparar(v, "!=", a["distinto"]), f"distinto de {_mostrar(a['distinto'])}"
    for clave, op in (("mayor", ">"), ("mayor_igual", ">="), ("menor", "<"), ("menor_igual", "<=")):
        if clave in a:
            return comparar(v, op, a[clave]), f"{op} {_mostrar(a[clave])}"
    if "es" in a:
        tipo = _tipo_json(v)
        return tipo == a["es"] or (a["es"] == "numero" and tipo == "entero"), f"de tipo {a['es']}"
    if "longitud" in a:
        esp = a["longitud"]
        largo = len(v) if isinstance(v, (str, list, dict)) else None
        if largo is None:
            return False, f"longitud {_mostrar(esp)}"
        if isinstance(esp, int):
            return largo == esp, f"longitud {esp}"
        ok = largo > esp.get("mayor", -1) and largo < esp.get("menor", float("inf"))
        return ok, "longitud " + _mostrar(esp)
    if "contiene" in a:
        if isinstance(v, str):
            return isinstance(a["contiene"], str) and a["contiene"] in v, f"contiene {_mostrar(a['contiene'])}"
        if isinstance(v, list):
            return any(comparar(x, "==", a["contiene"]) for x in v), f"contiene {_mostrar(a['contiene'])}"
        if isinstance(v, dict):
            return a["contiene"] in v, f"contiene la clave {_mostrar(a['contiene'])}"
        return False, f"contiene {_mostrar(a['contiene'])}"
    if "regex" in a:
        if not isinstance(v, str):
            return False, f"texto que coincide con la regex {a['regex']}"
        return buscar_regex(a["regex"], v) is not None, f"coincide con la regex {a['regex']}"
    return False, "?"


def _eval_json(a, resp):
    ruta = a["ruta"]
    try:
        datos = json.loads(_texto_cuerpo(resp))
    except ValueError:
        return False, f"{ruta} con la condición pedida", "cuerpo que no es JSON", "El cuerpo no es JSON válido"
    valores, multiple = evaluar_ruta(datos, ruta)
    if "existe" in a:
        existe = bool(valores)
        return existe == a["existe"], f"{ruta} {'existe' if a['existe'] else 'no existe'}", \
            "existe" if existe else "no existe", "" if existe == a["existe"] else "La ruta " + (
                "existe" if existe else "no existe")
    cuando = f"{ruta} "
    if not valores:
        return False, cuando + _cumple_json(None, a)[1], "la ruta no existe", "La ruta no se encontró en el cuerpo"
    resultados = [_cumple_json(v, a) for v in valores]
    esperado = cuando + resultados[0][1]
    if multiple and a.get("cualquiera"):
        ok = any(r[0] for r in resultados)
        esperado += " (en alguno)"
    else:
        ok = all(r[0] for r in resultados)
        esperado += " (en todos)" if multiple else ""
    obtenido = TAPADO if _ruta_sensible(ruta) else _mostrar(valores if multiple else valores[0])
    return ok, esperado, obtenido, "" if ok else "El valor no cumple la condición"


def _destino_redireccion(resp):
    if resp.redirecciones:
        return resp.url_final, resp.redirecciones[0]["estado"]
    loc = _cabeceras(resp, "location")
    if 300 <= resp.estado < 400 and loc:
        return urljoin(resp.url_final, loc[-1]), resp.estado
    return None, resp.estado


def _hoja(a, resp, sustituir):
    """Evalúa una aserción que no es combinador. Devuelve (cumplida, esperado, obtenido, motivo)."""
    sust = (lambda s: sustituir(s) if isinstance(s, str) else s) if sustituir else (lambda s: s)
    p = {k: (v if k in ("regex", "ruta", "tipo", "descripcion", "nombre") else sust(v)) for k, v in a.items()}
    tipo = a["tipo"]
    if tipo == "estado":
        if "igual" in p:
            return resp.estado == p["igual"], f"estado {p['igual']}", str(resp.estado), ""
        if "en" in p:
            return resp.estado in p["en"], f"estado en {p['en']}", str(resp.estado), ""
        if "entre" in p:
            return p["entre"][0] <= resp.estado <= p["entre"][1], f"estado entre {p['entre'][0]} y {p['entre'][1]}", \
                str(resp.estado), ""
        clases = p["clase"] if isinstance(p["clase"], list) else [p["clase"]]
        return f"{resp.estado // 100}xx" in clases, "estado de la clase " + " o ".join(clases), str(resp.estado), ""
    if tipo in ("cabecera_presente", "cabecera_ausente"):
        valores = _cabeceras(resp, p["nombre"])
        quiere = tipo == "cabecera_presente"
        return bool(valores) == quiere, f"cabecera {p['nombre']} {'presente' if quiere else 'ausente'}", \
            "presente" if valores else "ausente", ""
    if tipo == "cabecera_valor":
        valores = _cabeceras(resp, p["nombre"])
        if not valores:
            return False, f"cabecera {p['nombre']} " + _cumple_texto("", p, True)[1], "la cabecera no está", \
                "La cabecera no está en la respuesta"
        res = [_cumple_texto(v, p, bool(p.get("distinguir_mayusculas"))) for v in valores]
        if any(r[0] is None for r in res):
            return False, f"cabecera {p['nombre']} {res[0][1]}", "-", "regex demasiado costosa"
        return any(r[0] for r in res), f"cabecera {p['nombre']} {res[0][1]}", \
            TAPADO if cabecera_sensible(p["nombre"]) else " | ".join(valores), ""
    if tipo == "cuerpo":
        texto = _texto_cuerpo(resp)
        ok, esperado = _cumple_texto(texto, p, bool(p.get("distinguir_mayusculas", True)))
        if ok is None:
            return False, f"cuerpo {esperado}", "-", "regex demasiado costosa"
        return ok, f"cuerpo {esperado}", f"cuerpo de {len(resp.cuerpo)} bytes: {texto[:80]!r}", ""
    if tipo == "json":
        return _eval_json(p, resp)
    if tipo == "tiempo_maximo":
        return resp.tiempo_ms <= p["ms"], f"tiempo de respuesta de hasta {p['ms']} ms", f"{resp.tiempo_ms} ms", ""
    if tipo == "tamano_maximo":
        largo = len(resp.cuerpo)
        extra = " (cuerpo truncado)" if resp.truncado else ""
        return largo <= p["bytes"], \
            f"cuerpo de hasta {p['bytes']} bytes", f"{largo} bytes{extra}", ""
    if tipo == "redireccion":
        destino, estado = _destino_redireccion(resp)
        if destino is None:
            return False, "una redirección", f"estado {resp.estado} sin redirección", "La respuesta no redirige"
        ok = destino == p["destino"] if "destino" in p else (urlsplit(destino).hostname or "") == p["host"].lower()
        esperado = "redirección a " + (p.get("destino") or p.get("host"))
        if "estado" in p:
            ok = ok and estado == p["estado"]
            esperado += f" con estado {p['estado']}"
        return ok, esperado, f"redirección a {destino} con estado {estado}", ""
    raise ErrorCriterio([f"tipo desconocido {tipo}"])


def _describir(a: dict) -> str:
    tipo = a["tipo"]
    claves = {k: v for k, v in a.items() if k not in _COMUNES}
    if tipo in COMBINADORES:
        return {"todas": "Se cumplen todas", "alguna": "Se cumple alguna", "ninguna": "No se cumple ninguna"}[tipo]
    detalle = ", ".join(f"{k} {_mostrar(v)}" for k, v in claves.items())
    return f"{tipo.replace('_', ' ').capitalize()}: {detalle}" if detalle else tipo


def _evaluar(a, resp, sustituir, tapar) -> dict:
    descripcion = a.get("descripcion") or _describir(a)
    negar = bool(a.get("negar"))
    if a["tipo"] in COMBINADORES:
        hijos = [_evaluar(h, resp, sustituir, tapar) for h in a["de"]]
        cumplen = [h["cumplida"] for h in hijos]
        base = {"todas": all(cumplen), "alguna": any(cumplen), "ninguna": not any(cumplen)}[a["tipo"]]
        fallan = [h["descripcion"] for h in hijos if (not h["cumplida"] if a["tipo"] != "ninguna" else h["cumplida"])]
        esperado = {"todas": "todas las aserciones cumplidas", "alguna": "al menos una cumplida",
                    "ninguna": "ninguna cumplida"}[a["tipo"]]
        obtenido = f"{sum(cumplen)} de {len(cumplen)} cumplidas"
        motivo = "" if base else "Fallaron: " + "; ".join(fallan)
        res = {"hijos": hijos}
    else:
        try:
            base, esperado, obtenido, motivo = _hoja(a, resp, sustituir)
        except ErrorRegex as exc:
            base, esperado, obtenido, motivo = False, "regex acotada", "-", str(exc)
        except ErrorRuta as exc:
            base, esperado, obtenido, motivo = False, "ruta JSON válida", "-", str(exc)
        res = {}
    if negar:
        base = not base
        esperado = "no: " + esperado
        motivo = "" if base else (motivo or "La condición negada se cumplió")
    res.update({"descripcion": _cortar(descripcion, tapar), "cumplida": bool(base),
                "esperado": _cortar(esperado, tapar), "obtenido": _cortar(obtenido, tapar),
                "motivo": _cortar(motivo, tapar) if motivo else ""})
    return res


def evaluar(criterio: dict, respuesta, *, sustituir=None, tapar=None) -> dict:
    """Evalúa el criterio contra una respuesta.

    sustituir: texto -> texto que resuelve ${variable} en los valores esperados (no en regex ni rutas).
    tapar: texto -> texto que quita lo sensible de descripción, esperado, obtenido y motivo.
    Devuelve {descripcion, cumplida, esperado, obtenido, motivo} y, en los combinadores, `hijos` con el mismo formato."""
    errores = validar(criterio)
    if errores:
        raise ErrorCriterio(errores)
    return _evaluar(criterio, respuesta, sustituir, tapar)
