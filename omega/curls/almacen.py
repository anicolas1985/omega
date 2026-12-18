"""Almacenamiento y ejecución de las pruebas curl por objeto evaluado (etapa 2 de docs/curls-adhoc-diseno.md).

Cada alta o cambio crea una revisión nueva; las anteriores quedan para auditar. Borrar es una baja lógica.
La prueba se guarda con el curl ya tapado por el analizador (nunca con secretos pegados): los valores de
${SECRETO:nombre} no se guardan acá. Todavía no hay almacén de secretos (decisión D3 sin confirmar), así que
una prueba que usa secretos se puede guardar pero se informa «no ejecutada» hasta que existan.
"""
from __future__ import annotations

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
    """)


# ------------------------------------------------------------------------------------------------- hosts globales

def hosts_globales() -> list[str]:
    with data.connect() as con:
        fila = con.execute("SELECT value FROM storage_settings WHERE key=?", (CLAVE_HOSTS,)).fetchone()
    return json.loads(fila["value"]) if fila else []


def guardar_hosts_globales(hosts) -> list[str]:
    if not isinstance(hosts, list) or len(hosts) > MAX_HOSTS_GLOBALES or \
            not all(isinstance(h, str) and _RE_HOST.match(h.strip()) for h in hosts):
        raise EntradaInvalida(f"hosts_permitidos: lista de hasta {MAX_HOSTS_GLOBALES} nombres de host (con puerto opcional)")
    limpios = sorted({h.strip().lower() for h in hosts})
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

def _objeto(objeto: str) -> None:
    nodo = catalog.one(objeto)
    if not nodo or nodo["kind"] != "repository":
        raise EntradaInvalida("El objeto evaluado no existe")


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


def _con_valores(prueba: dict, objeto: str, valores) -> dict:
    """Copia de la prueba con los valores de sus variables: «repo» lo pone OMEGA y el resto lo da quien ejecuta.
    Solo se pueden dar valores a variables que la prueba declara."""
    declaradas = prueba.get("variables") or {}
    if valores is None:
        valores = {}
    if not isinstance(valores, dict) or any(k not in declaradas or not isinstance(v, str) for k, v in valores.items()):
        raise EntradaInvalida("variables: solo valores de texto para las variables que declara la prueba")
    nuevas = dict(declaradas)
    if "repo" in nuevas:
        nuevas["repo"] = catalog.one(objeto)["name"]
    nuevas.update({k: v for k, v in valores.items() if k != "repo"})
    return {**prueba, "variables": nuevas}


def ejecutar(objeto: str, id_: str, ejecutar_pedido=None, variables_dadas=None) -> dict:
    """Ejecución en seco. Sin almacén de secretos, una prueba que los usa se informa «no_ejecutada» sin abrir red.
    «resultado» es 1 si la prueba se cumplió y 0 en cualquier otro caso (incumplida, con error o sin ejecutar)."""
    actual = leer(objeto, id_)
    actual["prueba"] = _con_valores(actual["prueba"], objeto, variables_dadas)
    faltan = actual["secretos_requeridos"]
    if faltan:
        return {"estado": "no_ejecutada", "resultado": 0, "pasos": [],
                "advertencias": ["Faltan los secretos " + ", ".join(faltan) + ": todavía no hay dónde cargarlos."],
                "captura_hash": ""}
    resultado = variables.ejecutar_prueba(actual["prueba"], secretos={}, hosts_globales=hosts_globales(),
                                          ejecutar_pedido=ejecutar_pedido)
    resultado["resultado"] = int(resultado["estado"] == "cumplida")
    resultado["captura_hash"] = captura.hash_captura(captura.generar(resultado, nombre=actual["prueba"]["nombre"]))
    return resultado
