"""Estado de cada regla SAST (bloqueante, informativa, deshabilitada) y su efecto en el análisis.

Tres piezas:
- `regla_estados`: lo que configura un administrador, por regla o por categoría OWASP (con severidad opcional).
- `evaluacion_reglas_estado`: foto de esos estados tomada al crear la evaluación (`data.create`). `analyze()` usa la foto
  y no los estados de hoy: cambiar una regla después no reescribe el veredicto de una evaluación ya hecha ni el de su
  informe. Una evaluación sin foto (anterior a esta tabla) se analiza con los estados por defecto del catálogo, sin
  overrides, igual que antes de que existiera la biblioteca de reglas.
- `Resolutor`: aplica la precedencia a cada regla. Override de regla > override de categoría > `estado_defecto` del
  catálogo. Con varias categorías en conflicto gana la más estricta (bloqueante > informativa > deshabilitada): una regla
  nunca se deshabilita en silencio porque otra de sus categorías esté apagada.

Las reglas heredadas (Semgrep y flujos, `estado_defecto` null) solo admiten `bloqueante`, `deshabilitada` o sin override
(null: se comportan como hoy). `informativa` no les cambia nada, así que no se acepta como override de regla y se ignora
como override de categoría.
"""
from __future__ import annotations

import json
import sqlite3

from . import auth, catalogo_reglas, data
from .catalogo_reglas import ESTADOS, SEVERIDADES

AMBITOS = ("regla", "categoria")
ESTRICTEZ = {"bloqueante": 0, "informativa": 1, "deshabilitada": 2}
MAX_LIMITE = 200


class EstadoInvalido(ValueError):
    """Pedido de cambio de estado que no corresponde al catálogo."""


def crear_tablas(con: sqlite3.Connection) -> None:
    con.execute("""CREATE TABLE IF NOT EXISTS regla_estados(
        ambito TEXT NOT NULL CHECK(ambito IN ('regla','categoria')), clave TEXT NOT NULL,
        estado TEXT NOT NULL CHECK(estado IN ('bloqueante','informativa','deshabilitada')),
        severidad TEXT CHECK(severidad IN ('critica','alta','media','baja')),
        actualizado_por TEXT NOT NULL, actualizado_en TEXT NOT NULL, PRIMARY KEY(ambito, clave))""")
    con.execute("CREATE TABLE IF NOT EXISTS evaluacion_reglas_estado(evaluation_id TEXT PRIMARY KEY, estados TEXT NOT NULL)")


# ------------------------------------------------------------------ lectura y foto

def overrides(con: sqlite3.Connection) -> dict:
    """Estados vigentes: {"regla": {id: {estado, severidad}}, "categoria": {...}}."""
    salida: dict = {"regla": {}, "categoria": {}}
    for ambito, clave, estado, severidad in con.execute("SELECT ambito,clave,estado,severidad FROM regla_estados"):
        salida[ambito][clave] = {"estado": estado, "severidad": severidad}
    return salida


def congelar(con: sqlite3.Connection, eid: str) -> None:
    """Guarda la foto de los estados vigentes para la evaluación (misma transacción que su alta)."""
    con.execute("INSERT OR REPLACE INTO evaluacion_reglas_estado VALUES(?,?)",
                (eid, json.dumps(overrides(con), sort_keys=True)))


def foto_de(con: sqlite3.Connection, eid: str) -> dict | None:
    fila = con.execute("SELECT estados FROM evaluacion_reglas_estado WHERE evaluation_id=?", (eid,)).fetchone()
    if fila is None:
        return None
    try:
        foto = json.loads(fila[0])
    except ValueError:
        return None
    return foto if isinstance(foto, dict) else None


# ------------------------------------------------------------------ precedencia

def estado_de(regla: dict, foto: dict | None) -> tuple[str | None, str | None]:
    """(estado, severidad configurada) de una regla del catálogo. Estado None: comportamiento heredado, sin cambio."""
    foto = foto or {}
    heredada = regla["estado_defecto"] is None
    propio = (foto.get("regla") or {}).get(regla["id"])
    if isinstance(propio, dict) and propio.get("estado") in ESTADOS:
        return propio["estado"], propio.get("severidad")
    categorias = foto.get("categoria") or {}
    candidatos = [categorias[c] for c in (*regla["owasp"], *regla["owasp_llm"])
                  if isinstance(categorias.get(c), dict) and categorias[c].get("estado") in ESTADOS]
    if heredada:
        candidatos = [c for c in candidatos if c["estado"] != "informativa"]
    if candidatos:
        ganador = min(candidatos, key=lambda c: ESTRICTEZ[c["estado"]])["estado"]
        severidades = [c.get("severidad") for c in candidatos if c["estado"] == ganador and c.get("severidad")]
        return ganador, (min(severidades, key=SEVERIDADES.index) if severidades else None)
    return regla["estado_defecto"], None


def severidad_bloqueante(regla: dict, configurada: str | None) -> str | None:
    """Severidad que toma un hallazgo bloqueante: la configurada o `omega_severidad`. None en una heredada sin
    configurar: conserva la que ya calcula el SARIF."""
    return configurada or regla.get("omega_severidad")


class Resolutor:
    """Resuelve el `ruleId` de un SARIF contra el catálogo y los estados de una evaluación (con caché por regla)."""

    def __init__(self, foto: dict | None):
        self.foto = foto
        self._cache: dict[str, tuple[dict, str | None, str | None] | None] = {}

    def de(self, rule_id: str) -> tuple[dict, str | None, str | None] | None:
        """(regla del catálogo, estado, severidad de bloqueo) o None si el ruleId no está en el catálogo."""
        if rule_id not in self._cache:
            regla = catalogo_reglas.regla_de(rule_id)
            if regla is None:
                self._cache[rule_id] = None
            else:
                estado, configurada = estado_de(regla, self.foto)
                self._cache[rule_id] = (regla, estado, severidad_bloqueante(regla, configurada)
                                        if estado == "bloqueante" else None)
        return self._cache[rule_id]


def de_evaluacion(con: sqlite3.Connection, eid: str) -> Resolutor:
    return Resolutor(foto_de(con, eid))


# ------------------------------------------------------------------ API

def _como_lista(valor: str) -> list[str]:
    return [v.strip().lower() for v in valor.split(",") if v.strip()]


def _vista(regla: dict, foto: dict) -> dict:
    estado, severidad = estado_de(regla, foto)
    propio = (foto.get("regla") or {}).get(regla["id"])
    return {**regla, "estado_efectivo": estado, "heredada": regla["estado_defecto"] is None,
            "severidad_efectiva": severidad_bloqueante(regla, severidad) if estado == "bloqueante" else None,
            "override": ({"estado": propio["estado"], "severidad": propio["severidad"]} if propio else None)}


def listar(con: sqlite3.Connection, filtros: dict) -> dict:
    """Reglas del catálogo con su estado efectivo. Filtros: motor, lenguaje, owasp, estado, q, limit, offset.

    El filtro `estado` acepta bloqueante, informativa, deshabilitada o heredada (sin estado: comportamiento actual).
    Los contadores por estado se calculan sobre el total filtrado por los demás filtros, antes de paginar."""
    foto = overrides(con)
    motor = (filtros.get("motor") or "").lower()
    lenguaje = (filtros.get("lenguaje") or "").lower()
    owasp = (filtros.get("owasp") or "").upper()
    estado = (filtros.get("estado") or "").lower()
    texto = (filtros.get("q") or "").lower()
    if motor and motor not in ("semgrep", "opengrep"):
        raise EstadoInvalido("Motor inválido")
    if estado and estado not in (*ESTADOS, "heredada"):
        raise EstadoInvalido("Estado inválido")
    try:
        limit = min(max(int(filtros.get("limit") or 50), 1), MAX_LIMITE)
        offset = max(int(filtros.get("offset") or 0), 0)
    except ValueError:
        raise EstadoInvalido("Paginación inválida") from None
    visibles = []
    for regla in catalogo_reglas.cargar()["reglas"]:
        if motor and regla["motor"] != motor:
            continue
        if lenguaje and lenguaje not in (x.lower() for x in regla["lenguaje"]):
            continue
        if owasp and owasp not in (*regla["owasp"], *regla["owasp_llm"]):
            continue
        if texto and texto not in regla["id"].lower() and texto not in regla["mensaje"].lower():
            continue
        visibles.append(_vista(regla, foto))
    contadores = {k: 0 for k in (*ESTADOS, "heredada")}
    for v in visibles:
        contadores[v["estado_efectivo"] or "heredada"] += 1
    if estado:
        visibles = [v for v in visibles if (v["estado_efectivo"] or "heredada") == estado]
    return {"total": len(visibles), "limit": limit, "offset": offset, "contadores": contadores,
            "reglas": visibles[offset:offset + limit], "categorias": _categorias(foto)}


def _categorias(foto: dict) -> list[dict]:
    cuenta: dict[str, int] = {}
    for regla in catalogo_reglas.cargar()["reglas"]:
        for c in (*regla["owasp"], *regla["owasp_llm"]):
            cuenta[c] = cuenta.get(c, 0) + 1
    return [{"codigo": c["codigo"], "nombre": c["nombre"], "reglas": cuenta.get(c["codigo"], 0),
             "override": (foto.get("categoria") or {}).get(c["codigo"])}
            for c in catalogo_reglas.cargar()["categorias"]]


def cambiar(con: sqlite3.Connection, actor: str, ambito: object, clave: object, estado: object,
            severidad: object = None) -> tuple[str, str]:
    """Fija (o quita, con estado None) el override de una regla o categoría. Devuelve (antes, despues) para auditar."""
    if ambito not in AMBITOS:
        raise EstadoInvalido("Ámbito inválido: regla o categoria")
    if not isinstance(clave, str):
        raise EstadoInvalido("Clave inválida")
    if ambito == "regla":
        regla = catalogo_reglas.cargar()["por_id"].get(clave)
        if regla is None:
            raise EstadoInvalido("Regla inexistente en el catálogo")
    elif clave not in {c["codigo"] for c in catalogo_reglas.cargar()["categorias"]}:
        raise EstadoInvalido("Categoría OWASP inexistente en el catálogo")
    if estado is not None and estado not in ESTADOS:
        raise EstadoInvalido("Estado inválido: bloqueante, informativa o deshabilitada")
    if severidad is not None and severidad not in SEVERIDADES:
        raise EstadoInvalido("Severidad inválida: critica, alta, media o baja")
    if estado is None and severidad is not None:
        raise EstadoInvalido("La severidad necesita un estado")
    if severidad is not None and estado != "bloqueante":
        raise EstadoInvalido("Solo una regla bloqueante lleva severidad")
    if ambito == "regla" and estado == "informativa" and regla["estado_defecto"] is None:
        raise EstadoInvalido("Una regla heredada solo admite bloqueante, deshabilitada o sin override")
    previo = con.execute("SELECT estado,severidad FROM regla_estados WHERE ambito=? AND clave=?",
                         (ambito, clave)).fetchone()
    antes = _texto(previo[0], previo[1]) if previo else "sin override"
    if estado is None:
        con.execute("DELETE FROM regla_estados WHERE ambito=? AND clave=?", (ambito, clave))
    else:
        con.execute("INSERT OR REPLACE INTO regla_estados VALUES(?,?,?,?,?,?)",
                    (ambito, clave, estado, severidad, actor, data.now()))
    return antes, _texto(estado, severidad) if estado else "sin override"


def consultar(filtros: dict) -> dict:
    with data.connect() as con:
        return listar(con, filtros)


def modificar(actor: str, ambito: object, clave: object, estado: object, severidad: object = None) -> tuple[str, str]:
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        try:
            antes, despues = cambiar(con, actor, ambito, clave, estado, severidad)
            # Misma transacción: si la auditoría no se escribe, el cambio de estado se deshace.
            auth.audit(actor, "ajustes.reglas", f"{ambito}:{clave}:{antes}->{despues}", con=con)
            return antes, despues
        except BaseException:
            con.execute("ROLLBACK")
            raise


def _texto(estado: str, severidad: str | None) -> str:
    return estado + (":" + severidad if severidad else "")
