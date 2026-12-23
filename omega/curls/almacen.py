"""Almacenamiento y ejecución de las pruebas curl por objeto evaluado (etapa 2 de docs/curls-adhoc-diseno.md).

Cada alta o cambio crea una revisión nueva; las anteriores quedan para auditar. Borrar es una baja lógica.
La prueba se guarda con el curl ya tapado por el analizador (nunca con secretos pegados): los valores de
${SECRETO:nombre} no se guardan acá: se leen de la bóveda (omega/boveda.py) al ejecutar. Si falta alguno,
la prueba se informa «no ejecutada».
"""
from __future__ import annotations

import functools
import json
import re
import secrets as _azar
import shlex

from .. import catalog, data
from ..errores import EntradaInvalida
from . import captura, cliente, variables
from .analizador import ErrorCurl, analizar

CLAVE_HOSTS = "curls_hosts"
MAX_HOSTS_GLOBALES = 50
MAX_PRUEBAS_POR_OBJETO = 50
MAX_JSON = 256 * 1024
_RE_ID = re.compile(r"^cu-[a-f0-9]{20}$")
_RE_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?$")


def initialize(con) -> None:
    con.executescript("""
    CREATE TABLE IF NOT EXISTS curl_pruebas(
      id TEXT NOT NULL, revision INTEGER NOT NULL, objeto TEXT NOT NULL, prueba TEXT NOT NULL,
      creada TEXT NOT NULL, creada_por TEXT NOT NULL, borrada INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(id, revision));
    CREATE INDEX IF NOT EXISTS ix_curl_pruebas_objeto ON curl_pruebas(objeto);
    CREATE TABLE IF NOT EXISTS curl_variables(
      objeto TEXT NOT NULL, nombre TEXT NOT NULL, valor TEXT NOT NULL, PRIMARY KEY(objeto, nombre));
    """)


# ------------------------------------------------------------------------------------------------- hosts globales

def hosts_globales() -> list[str]:
    with data.connect() as con:
        fila = con.execute("SELECT value FROM storage_settings WHERE key=?", (CLAVE_HOSTS,)).fetchone()
    return json.loads(fila["value"]) if fila else []


def _limpiar_hosts(hosts, campo: str = "hosts_permitidos") -> list[str]:
    if not isinstance(hosts, list) or len(hosts) > MAX_HOSTS_GLOBALES or \
            not all(isinstance(h, str) and _RE_HOST.match(h.strip()) for h in hosts):
        raise EntradaInvalida(f"{campo}: lista de hasta {MAX_HOSTS_GLOBALES} nombres de host (con puerto opcional)")
    return sorted({h.strip().lower() for h in hosts})


def hosts_nuevos(hosts) -> list[str]:
    """Los hosts de la lista que todavía no están entre los globales (ya normalizados)."""
    return sorted(set(_limpiar_hosts(hosts)) - set(hosts_globales()))


def exigir_confirmacion_hosts(hosts, confirmados) -> list[str]:
    """Control compensatorio (sección 9.3): agregar un host global abre la red de todas las pruebas, así que
    quien lo hace tiene que repetir explícitamente los hosts nuevos. Devuelve los hosts nuevos ya confirmados."""
    nuevos = hosts_nuevos(hosts)
    if nuevos and _limpiar_hosts(confirmados if confirmados is not None else [], "confirmar_hosts_nuevos") != nuevos:
        raise EntradaInvalida("Hay hosts globales nuevos: confirmalos en confirmar_hosts_nuevos para guardarlos: "
                              + ", ".join(nuevos))
    return nuevos


def guardar_hosts_globales(hosts) -> list[str]:
    limpios = _limpiar_hosts(hosts)
    with data.connect() as con:
        con.execute("INSERT INTO storage_settings(key,value) VALUES(?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (CLAVE_HOSTS, json.dumps(limpios)))
    return limpios


# ------------------------------------------------------------------------------------------------------- análisis

def _salida_pedido(p: dict) -> dict:
    """Pedido tapado para mostrar: el analizador ya reemplazó los secretos por ${SECRETO:...}."""
    cuerpo = p.get("cuerpo")
    return {"metodo": p.get("metodo", "GET"), "url": p.get("url", ""),
            "cabeceras": [[str(n), str(v)] for n, v in p.get("cabeceras") or []],
            "cuerpo": {"tipo": str(cuerpo.get("tipo", "")), "texto": str(cuerpo.get("texto", ""))} if cuerpo else None}


def curl_tapado(pedido: dict) -> str | None:
    """Curl equivalente al pedido ya tapado (sin valores secretos). None si no se puede escribir de forma segura
    (cuerpo multipart: lleva un boundary propio que no se reconstruye)."""
    cuerpo = pedido.get("cuerpo")
    if cuerpo and cuerpo.get("tipo") == "multipart":
        return None
    q = shlex.quote
    partes = ["curl", "-X", pedido["metodo"], q(pedido["url"])]
    for n, v in pedido.get("cabeceras") or []:
        partes += ["-H", q(f"{n}: {v}")]
    if cuerpo:
        partes += ["--data-raw", q(cuerpo["texto"])]
    if pedido.get("auth_basica"):
        partes += ["-u", q(f"{pedido['auth_basica']['usuario']}:{pedido['auth_basica']['clave']}")]
    if pedido.get("comprimido"):
        partes.append("--compressed")
    if pedido.get("seguir_redirecciones"):
        partes += ["-L", "--max-redirs", str(pedido["max_redirecciones"])]
    partes += ["-m", str(pedido["tiempo_maximo_s"]), "--connect-timeout", str(pedido["tiempo_conexion_s"])]
    if pedido.get("tls_inseguro_pedido"):
        partes.append("-k")
    return " ".join(partes)


def tapar_pasos(prueba: dict) -> None:
    """Reemplaza el curl de cada paso por su versión tapada cuando traía credenciales en claro (A7)."""
    tls = bool(prueba.get("permitir_tls_inseguro"))
    for i, paso in enumerate(prueba.get("pasos") if isinstance(prueba.get("pasos"), list) else []):
        if not isinstance(paso, dict) or not isinstance(paso.get("curl"), str):
            continue
        try:
            r = analizar(paso["curl"], permitir_tls_inseguro=tls)
        except ErrorCurl:
            continue  # validar_prueba informa el error con su ruta
        if r["secretos_a_cargar"] and len(r["pedidos"]) == 1:
            tapado = curl_tapado(r["pedidos"][0])
            if tapado is None:
                raise EntradaInvalida(f"pasos[{i}].curl: trae credenciales en claro dentro de un cuerpo multipart; "
                                      "reemplazalas por ${SECRETO:nombre} antes de guardar")
            paso["curl"] = tapado


def analizar_texto(texto, permitir_tls_inseguro: bool = False) -> dict:
    """Analiza un curl pegado sin guardar ni ejecutar. Los errores del analizador vuelven como dato, no como 400."""
    if not isinstance(texto, str) or not texto.strip():
        raise EntradaInvalida("Falta el texto del comando curl")
    try:
        r = analizar(texto, permitir_tls_inseguro=bool(permitir_tls_inseguro))
    except ErrorCurl as exc:
        return {"pedidos": [], "curl_tapado": "", "secretos_a_cargar": [], "advertencias": [],
                "error": {"mensaje": exc.mensaje, "opcion": str(exc.opcion or ""),
                          "posicion": int(exc.columna or 0)}}
    tapado = curl_tapado(r["pedidos"][0]) if len(r["pedidos"]) == 1 else None
    return {"pedidos": [_salida_pedido(p) for p in r["pedidos"]], "curl_tapado": tapado or "",
            "secretos_a_cargar": [{"nombre": str(s.get("nombre", "")), "origen": str(s.get("origen", ""))}
                                  for s in r["secretos_a_cargar"]],
            "advertencias": [{"opcion": str(a.get("opcion", "")), "mensaje": str(a.get("mensaje", ""))}
                             for a in r["advertencias"]],
            "error": None}


# ------------------------------------------------------------------------------------------------------- pruebas

def _objeto(objeto: str) -> dict:
    """Una prueba se define en cualquier nodo del catálogo y vale para los repositorios que cuelgan de él."""
    nodo = catalog.one(objeto)
    if not nodo:
        raise EntradaInvalida("El objeto del catálogo no existe")
    return nodo


def _linea(objeto: str) -> list[dict]:
    """El nodo y sus ancestros, del más cercano a la raíz del catálogo."""
    linea, nodo = [], catalog.one(objeto)
    while nodo and len(linea) < 8:
        linea.append(nodo)
        nodo = catalog.one(nodo["parent_id"]) if nodo["parent_id"] else None
    return linea


# Variables que OMEGA completa sola con el nombre del nodo del catálogo.
DEL_SISTEMA = {"repo": "repository", "componente": "component", "producto": "product", "institucion": "institution"}
# Variables que OMEGA completa con el escaneo: el de la evaluación en curso o, en una ejecución en seco, el último del repo.
DEL_ESCANEO = ("rama", "commit", "lenguaje", "lenguaje_sonar")
# Clave de lenguaje de SonarQube para cada lenguaje que detecta OMEGA (omega/web/deteccion.py).
LENGUAJE_SONAR = {"python": "py", "javascript": "js", "typescript": "ts", "csharp": "cs", "golang": "go"}
MAX_VARIABLES_NODO = 50


@functools.lru_cache(maxsize=64)
def _lenguaje_de_entrada(input_id: str) -> str:
    """Lenguaje principal del código escaneado (el de más archivos); vacío si la entrada ya no está."""
    from ..web.source import profile_archive
    zip_ = data.ROOT / "inputs" / (input_id + ".zip")
    if not zip_.is_file():
        return ""
    try:
        lenguajes = profile_archive(zip_)[0].lenguajes
    except Exception:  # una entrada ilegible deja la variable sin valor; la prueba informa qué falta
        return ""
    return lenguajes[0] if lenguajes else ""


def _valores_escaneo(input_id: str, rama: str, revision: str, ref: str) -> dict:
    valores = {"rama": rama or ref or "", "commit": revision or "", "lenguaje": _lenguaje_de_entrada(input_id)}
    valores["lenguaje_sonar"] = LENGUAJE_SONAR.get(valores["lenguaje"], valores["lenguaje"])
    return {k: v for k, v in valores.items() if v}


def variables_escaneo(repo: str, eid: str | None = None) -> dict:
    """rama, commit y lenguaje del escaneo `eid` o, si no se da, del último escaneo del repositorio."""
    with data.connect() as con:
        if eid:
            ev = con.execute("SELECT id, input_id, branch FROM evaluation_display WHERE id=?", (eid,)).fetchone()
        else:
            ev = con.execute("SELECT id, input_id, branch FROM evaluation_display WHERE repository_id=? "
                             "ORDER BY created DESC LIMIT 1", (repo,)).fetchone()
        if not ev:
            return {}
        rev = con.execute("SELECT revision, requested_ref FROM input_revisions WHERE input_id=?",
                          (ev["input_id"],)).fetchone()
    return _valores_escaneo(ev["input_id"], ev["branch"], rev["revision"] if rev else "", rev["requested_ref"] if rev else "")


def variables_nodo(objeto: str) -> dict:
    _objeto(objeto)
    with data.connect() as con:
        return {f["nombre"]: f["valor"] for f in
                con.execute("SELECT nombre, valor FROM curl_variables WHERE objeto=? ORDER BY nombre", (objeto,))}


def guardar_variables_nodo(objeto: str, valores) -> dict:
    """Reemplaza las variables propias del nodo. Se heredan hacia abajo; el nodo más cercano al repositorio gana."""
    _objeto(objeto)
    if not isinstance(valores, dict) or len(valores) > MAX_VARIABLES_NODO:
        raise EntradaInvalida(f"variables: objeto de hasta {MAX_VARIABLES_NODO} variables")
    for k, v in valores.items():
        if not variables._RE_NOMBRE.match(str(k)) or k in DEL_SISTEMA or k in DEL_ESCANEO:
            raise EntradaInvalida(f"variables.{k}: nombre [a-z][a-z0-9_] que no sea {', '.join((*DEL_SISTEMA, *DEL_ESCANEO))}")
        if not isinstance(v, str) or len(v.encode()) > variables.MAX_VALOR or any(ord(c) < 32 for c in v):
            raise EntradaInvalida(f"variables.{k}: texto de una línea de hasta {variables.MAX_VALOR // 1024} KiB")
    with data.connect() as con:
        con.execute("DELETE FROM curl_variables WHERE objeto=?", (objeto,))
        con.executemany("INSERT INTO curl_variables(objeto,nombre,valor) VALUES(?,?,?)",
                        [(objeto, k, v) for k, v in valores.items()])
    return variables_nodo(objeto)


def variables_catalogo(repo: str, eid: str | None = None) -> dict:
    """Lo que vale cada variable del catálogo para un repositorio: las del sistema, las del escaneo y las propias heredadas."""
    linea = _linea(repo)
    valores = {}
    with data.connect() as con:
        for nodo in reversed(linea):  # de la raíz al repositorio: el más cercano pisa
            valores.update({f["nombre"]: f["valor"] for f in
                            con.execute("SELECT nombre, valor FROM curl_variables WHERE objeto=?", (nodo["id"],))})
    valores.update({nombre: n["name"] for nombre, tipo in DEL_SISTEMA.items() for n in linea if n["kind"] == tipo})
    valores.update(variables_escaneo(repo, eid))
    return valores


def _repositorios_bajo(objeto: str) -> list[dict]:
    """Repositorios del catálogo que cuelgan del nodo (él mismo si lo es), con su línea de ancestros."""
    todos = {n["id"]: n for n in catalog.nodes()}
    repos = []
    for n in todos.values():
        if n["kind"] != "repository":
            continue
        linea, actual = [], n
        while actual and len(linea) < 8:
            linea.append(actual)
            actual = todos.get(actual["parent_id"])
        if any(a["id"] == objeto for a in linea):
            repos.append({"nodo": n, "linea": linea})
    return sorted(repos, key=lambda r: r["nodo"]["name"].lower())


def repositorios_con_escaneo(objeto: str) -> list[dict]:
    """Repositorios bajo un nodo con su último escaneo, calculado una sola vez (una consulta para todos).

    Cada elemento lleva `nodo`, `linea`, `escaneo` (rama, commit, lenguaje; vacío si nunca se escaneó) y `url`
    de la fuente (https://host/proyecto, sin credenciales; vacía si no hay).
    """
    repos = _repositorios_bajo(objeto)
    if not repos:
        return []
    with data.connect() as con:
        filas = con.execute(
            "SELECT repository_id, input_id, branch, revision, requested_ref, repository FROM ("
            " SELECT e.repository_id, e.input_id, e.branch, r.revision, r.requested_ref, r.repository,"
            "  ROW_NUMBER() OVER (PARTITION BY e.repository_id ORDER BY e.created DESC) AS n"
            " FROM evaluation_display e LEFT JOIN input_revisions r ON r.input_id=e.input_id"
            " WHERE e.repository_id IN (SELECT value FROM json_each(?))) WHERE n=1",
            (json.dumps([r["nodo"]["id"] for r in repos]),)).fetchall()
    ultimo = {f["repository_id"]: f for f in filas}
    for r in repos:
        f = ultimo.get(r["nodo"]["id"])
        r["escaneo"] = _valores_escaneo(f["input_id"], f["branch"], f["revision"], f["requested_ref"]) if f else {}
        r["url"] = (f["repository"] if f else "") or ""
    return repos


def repositorios_para_mostrar(repos: list[dict]) -> list[dict]:
    return [{"id": r["nodo"]["id"], "nombre": r["nodo"]["name"], "url": r["url"],
             **{k: r["escaneo"].get(k, "") for k in DEL_ESCANEO}} for r in repos]


def variables_sistema(objeto: str, repos: list[dict] | None = None) -> list[dict]:
    """Variables que OMEGA completa sola, de solo lectura, para mostrarlas junto a las manuales de un nodo.

    Cada una lleva nombre, origen, valor (None si todavía no se conoce) y estado: «efectivo», «por_repositorio»
    (un nodo superior cuyos repositorios no coinciden o no tienen todos el dato) o «al_evaluar» (depende de la evaluación).
    En un nodo que no es repositorio, el valor de lo que está debajo se muestra solo si es inequívoco: un único
    nombre de ese tipo o el mismo dato del escaneo en todos los repositorios de abajo. `repos` son los de
    `repositorios_con_escaneo(objeto)`, para no repetir consultas dentro de un mismo request. De la bóveda solo
    se informa el alias (estado «secreto», sin valor): el valor nunca sale de aquí.
    """
    linea = _linea(objeto)
    es_repo = bool(linea) and linea[0]["kind"] == "repository"
    if repos is None:
        repos = repositorios_con_escaneo(objeto)
    abajo = [] if es_repo else repos
    filas = []
    for nombre, tipo in DEL_SISTEMA.items():
        nodo = next((n for n in linea if n["kind"] == tipo), None)
        if nodo:
            filas.append({"nombre": nombre, "origen": f"Catálogo ({tipo})", "valor": nodo["name"], "estado": "efectivo"})
            continue
        nombres = {n["name"] for r in abajo for n in r["linea"] if n["kind"] == tipo}
        if len(nombres) == 1:
            filas.append({"nombre": nombre, "origen": f"Catálogo ({tipo}) bajo este nodo", "valor": nombres.pop(),
                          "estado": "efectivo"})
        elif nombres:
            filas.append({"nombre": nombre, "origen": f"Catálogo ({tipo}): varía según el repositorio", "valor": None,
                          "estado": "por_repositorio"})
        else:
            filas.append({"nombre": nombre, "origen": f"Catálogo ({tipo})", "valor": None, "estado": "al_evaluar"})
    if es_repo:
        escaneos = [repos[0]["escaneo"] if repos else variables_escaneo(objeto)]
    else:
        escaneos = [r["escaneo"] for r in abajo]
    for nombre in DEL_ESCANEO:
        con_dato = [e[nombre] for e in escaneos if e.get(nombre)]  # un dato vacío cuenta como ausente, igual que al ejecutar
        valores = set(con_dato)
        if len(valores) == 1 and len(con_dato) == len(escaneos):
            filas.append({"nombre": nombre, "origen": "Último escaneo" if es_repo or len(escaneos) == 1
                          else "Último escaneo (igual en todos los repositorios)", "valor": valores.pop(), "estado": "efectivo"})
        elif valores:
            motivo = "varía según el repositorio" if len(valores) > 1 else f"{len(con_dato)} de {len(escaneos)} repositorios con dato"
            filas.append({"nombre": nombre, "origen": f"Último escaneo: {motivo}", "valor": None, "estado": "por_repositorio"})
        else:
            filas.append({"nombre": nombre, "origen": "Escaneo de la evaluación", "valor": None, "estado": "al_evaluar"})
    filas.extend({"nombre": "${SECRETO:" + alias + "}", "origen": "Bóveda de secretos", "valor": None, "estado": "secreto"}
                 for alias in secretos_disponibles())
    return filas


def secretos_disponibles() -> list[str]:
    """Alias de la bóveda que una prueba puede usar como ${SECRETO:alias}. Solo nombres, nunca valores."""
    from .. import boveda
    try:
        return [s["alias"] for s in boveda.listar("curl") if s["kind"] in variables.KINDS_CURL]
    except Exception:  # bóveda sin clave o ilegible: la pantalla simplemente no ofrece secretos
        return []


def nombres_catalogo() -> list[str]:
    """Nombres disponibles para elegir en una prueba: los del sistema y los cargados en algún nodo."""
    with data.connect() as con:
        propios = [f["nombre"] for f in con.execute("SELECT DISTINCT nombre FROM curl_variables ORDER BY nombre")]
    return list(DEL_SISTEMA) + list(DEL_ESCANEO) + [n for n in propios if n not in DEL_SISTEMA and n not in DEL_ESCANEO]


def _validar(prueba) -> dict:
    if not isinstance(prueba, dict) or len(json.dumps(prueba)) > MAX_JSON:
        raise EntradaInvalida("La prueba tiene que ser un objeto de hasta 256 KiB")
    errores = variables.validar_prueba(prueba)
    permitidos = hosts_globales()
    for i, h in enumerate(prueba.get("hosts_permitidos") if isinstance(prueba.get("hosts_permitidos"), list) else []):
        if isinstance(h, str) and not cliente._declarado(h.split(":")[0].lower(), _puerto(h), permitidos):
            errores.append(f"hosts_permitidos[{i}]: «{h}» no está en los hosts permitidos globales (Ajustes)")
    if errores:
        raise EntradaInvalida("; ".join(errores[:10]) + (f" (y {len(errores) - 10} más)" if len(errores) > 10 else ""))
    return prueba


def _puerto(host: str) -> int | None:
    return int(host.rsplit(":", 1)[1]) if ":" in host else None


def _fila(f) -> dict:
    prueba = json.loads(f["prueba"])
    return {"id": f["id"], "objeto": f["objeto"], "revision": f["revision"], "creada": f["creada"],
            "creada_por": f["creada_por"], "prueba": prueba,
            "secretos_requeridos": sorted(variables.secretos_requeridos(prueba))}


AVISO_RED = ("Primera prueba curl guardada. Para que se ejecute en las evaluaciones, plataforma tiene que habilitar la red: "
             "el Worker debe llegar al Core (TCP 8080) y el Core debe llegar a los hosts declarados (DNS y puerto 80 o 443). "
             "Sin eso las evaluaciones del objeto salen parciales, con la prueba en error. Detalle en docs/curls-evaluacion-red.md.")


def listar_todas() -> list[dict]:
    """Todas las pruebas vigentes, de cualquier nodo del catálogo."""
    with data.connect() as con:
        filas = con.execute(
            "SELECT p.* FROM curl_pruebas p JOIN (SELECT id, MAX(revision) r FROM curl_pruebas GROUP BY id) u "
            "ON u.id=p.id AND u.r=p.revision WHERE p.borrada=0 ORDER BY p.creada, p.id").fetchall()
    return [_fila(f) for f in filas]


def listar(objeto: str) -> list[dict]:
    _objeto(objeto)
    with data.connect() as con:
        filas = con.execute(
            "SELECT p.* FROM curl_pruebas p JOIN (SELECT id, MAX(revision) r FROM curl_pruebas WHERE objeto=? "
            "GROUP BY id) u ON u.id=p.id AND u.r=p.revision WHERE p.borrada=0 ORDER BY p.creada, p.id", (objeto,)).fetchall()
    return [_fila(f) for f in filas]


def leer(objeto: str, id_: str) -> dict:
    _objeto(objeto)
    if not _RE_ID.match(id_):
        raise EntradaInvalida("Identificador de prueba inválido")
    with data.connect() as con:
        f = con.execute("SELECT * FROM curl_pruebas WHERE id=? AND objeto=? ORDER BY revision DESC LIMIT 1",
                        (id_, objeto)).fetchone()
    if not f or f["borrada"]:
        raise LookupError("La prueba no existe")
    return _fila(f)


def guardar(objeto: str, prueba, actor: str, id_: str | None = None) -> dict:
    _objeto(objeto)
    if isinstance(prueba, dict):
        prueba = json.loads(json.dumps(prueba))  # copia: tapar_pasos no cambia lo que recibió el llamador
        tapar_pasos(prueba)
    _validar(prueba)
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        if id_ is None:
            hay = con.execute("SELECT COUNT(*) n FROM curl_pruebas p JOIN (SELECT id, MAX(revision) r FROM curl_pruebas "
                              "WHERE objeto=? GROUP BY id) u ON u.id=p.id AND u.r=p.revision WHERE p.borrada=0",
                              (objeto,)).fetchone()["n"]
            if hay >= MAX_PRUEBAS_POR_OBJETO:
                raise EntradaInvalida(f"Un objeto admite hasta {MAX_PRUEBAS_POR_OBJETO} pruebas")
            id_, revision = "cu-" + _azar.token_hex(10), 1
        else:
            f = con.execute("SELECT revision, borrada FROM curl_pruebas WHERE id=? AND objeto=? "
                            "ORDER BY revision DESC LIMIT 1", (id_, objeto)).fetchone()
            if not f or f["borrada"]:
                raise LookupError("La prueba no existe")
            revision = f["revision"] + 1
        con.execute("INSERT INTO curl_pruebas(id,revision,objeto,prueba,creada,creada_por) VALUES(?,?,?,?,?,?)",
                    (id_, revision, objeto, json.dumps(prueba, ensure_ascii=False, sort_keys=True), data.now(), actor[:64]))
    return leer(objeto, id_)


def borrar(objeto: str, id_: str, actor: str) -> None:
    actual = leer(objeto, id_)
    with data.connect() as con:
        con.execute("INSERT INTO curl_pruebas(id,revision,objeto,prueba,creada,creada_por,borrada) VALUES(?,?,?,?,?,?,1)",
                    (id_, actual["revision"] + 1, objeto, json.dumps(actual["prueba"], ensure_ascii=False, sort_keys=True),
                     data.now(), actor[:64]))


# ------------------------------------------------------------------------------------------------------ ejecución

_ULTIMA: dict[str, float] = {}
ESPERA_S = 3


def puede_ejecutar(id_: str, ahora=None) -> bool:
    """Límite de frecuencia por prueba (A9): una ejecución en seco cada ESPERA_S segundos."""
    import time
    ahora = time.monotonic() if ahora is None else ahora
    if ahora - _ULTIMA.get(id_, -ESPERA_S) < ESPERA_S:
        return False
    if len(_ULTIMA) > 1000:
        _ULTIMA.clear()
    _ULTIMA[id_] = ahora
    return True


def _con_valores(prueba: dict, repo: str, valores, eid: str | None = None) -> dict:
    """Copia de la prueba con los valores de sus variables: las del catálogo salen del repositorio (y sus ancestros),
    las fijas quedan como están y quien ejecuta puede pisar una fija. Solo variables que la prueba declara."""
    declaradas = prueba.get("variables") or {}
    if valores is None:
        valores = {}
    if not isinstance(valores, dict) or any(k not in declaradas or not isinstance(v, str) for k, v in valores.items()):
        raise EntradaInvalida("variables: solo valores de texto para las variables que declara la prueba")
    nuevas = dict(declaradas)
    # «repo» siempre fue del catálogo, aunque la prueba sea anterior a la clave «catalogo».
    del_catalogo = set(prueba.get("catalogo") or []) | ({"repo"} & set(declaradas))
    if del_catalogo:
        catalogo = variables_catalogo(repo, eid)
        faltan = sorted(n for n in del_catalogo if n not in catalogo)
        if faltan:
            del_escaneo = [n for n in faltan if n in DEL_ESCANEO]
            if del_escaneo:
                raise EntradaInvalida("Falta el valor de " + ", ".join("${" + n + "}" for n in del_escaneo) + ": sale del "
                                      "escaneo y " + catalog.one(repo)["name"] + " todavía no tiene uno que lo defina")
            raise EntradaInvalida("Falta el valor de " + ", ".join("${" + n + "}" for n in faltan) + " en el catálogo de "
                                  + catalog.one(repo)["name"] + " (Ajustes → Pruebas curl → Variables del catálogo)")
        nuevas.update({n: catalogo[n] for n in del_catalogo})
    nuevas.update({k: v for k, v in valores.items() if k not in del_catalogo})
    return {**prueba, "variables": nuevas}


def _repositorio(objeto: str, repo: str | None) -> str:
    """El repositorio contra el que corre: el propio objeto, o uno que cuelgue de él."""
    if catalog.one(objeto)["kind"] == "repository" and not repo:
        return objeto
    nodo = catalog.one(repo or "")
    if not nodo or nodo["kind"] != "repository" or objeto not in {n["id"] for n in _linea(repo)}:
        raise EntradaInvalida("repositorio: elegí un repositorio que cuelgue de donde está definida la prueba")
    return repo


def ejecutar(objeto: str, id_: str, ejecutar_pedido=None, variables_dadas=None, repo: str | None = None,
             eid: str | None = None) -> dict:
    """Ejecución en seco. Si falta en la bóveda un secreto que la prueba usa, se informa «no_ejecutada» sin abrir red.
    «resultado» es 1 si la prueba se cumplió y 0 en cualquier otro caso (incumplida, con error o sin ejecutar)."""
    actual = leer(objeto, id_)
    actual["prueba"] = _con_valores(actual["prueba"], _repositorio(objeto, repo), variables_dadas, eid)
    secretos = variables.SecretosDeBoveda()
    faltan = [n for n in actual["secretos_requeridos"] if secretos.obtener(n) is None]
    if faltan:
        return {"estado": "no_ejecutada", "resultado": 0, "pasos": [],
                "advertencias": ["Faltan en la bóveda (o no son de uso curl) los secretos " + ", ".join(faltan) + "."],
                "captura_hash": ""}
    resultado = variables.ejecutar_prueba(actual["prueba"], secretos=secretos, hosts_globales=hosts_globales(),
                                          ejecutar_pedido=ejecutar_pedido)
    resultado["resultado"] = int(resultado["estado"] == "cumplida")
    resultado["captura_hash"] = captura.hash_captura(captura.generar(resultado, nombre=actual["prueba"]["nombre"]))
    return resultado
