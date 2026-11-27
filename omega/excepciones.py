"""Excepciones de hallazgos: riesgo aceptado con aprobador distinto, vencimiento y auditoría.

Una excepción se ata al repositorio y a la identidad estable del hallazgo (regla, archivo y orden de
aparición). Mientras está aprobada y vigente, el hallazgo se informa como exceptuado: no bloquea el
gate ni se envía a DefectDojo. Al vencer, vuelve a ser un hallazgo real sin ninguna otra acción.
"""
from __future__ import annotations

import hashlib
import re
import uuid
from datetime import date, datetime, timedelta, timezone

from . import auth, data

SEVERIDADES = ("critica", "alta", "media", "baja", "informativa", "indeterminada")
# Plazo máximo, en días desde la aprobación. Ajustable por el administrador.
TOPES_INICIALES = {"critica": 10, "alta": 30, "media": 60, "baja": 90, "informativa": 90, "indeterminada": 30}


class ExcepcionError(ValueError):
    """Operación inválida comunicable al usuario."""


def initialize() -> None:
    with data.connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS excepciones(
          id TEXT PRIMARY KEY, repository_id TEXT NOT NULL, finding_id TEXT NOT NULL,
          engine TEXT NOT NULL, rule TEXT NOT NULL, path TEXT NOT NULL, severity TEXT NOT NULL,
          reason TEXT NOT NULL, expires TEXT NOT NULL, state TEXT NOT NULL,
          proposed_by TEXT NOT NULL, proposed TEXT NOT NULL,
          decided_by TEXT, decided TEXT, decision_note TEXT NOT NULL DEFAULT '', huella TEXT);
        CREATE INDEX IF NOT EXISTS excepciones_repo ON excepciones(repository_id, state);
        CREATE TABLE IF NOT EXISTS excepciones_topes(severity TEXT PRIMARY KEY, days INTEGER NOT NULL);
        """)


def _hoy() -> date:
    return datetime.now(timezone.utc).date()


def topes() -> dict[str, int]:
    initialize()
    with data.connect() as con:
        guardados = {r["severity"]: r["days"] for r in con.execute("SELECT severity,days FROM excepciones_topes")}
    return {**TOPES_INICIALES, **guardados}


def definir_topes(actor: str, valores: dict) -> dict[str, int]:
    if not isinstance(valores, dict) or not valores:
        raise ExcepcionError("Topes inválidos")
    with data.connect() as con:
        for severidad, dias in valores.items():
            if severidad not in SEVERIDADES or not isinstance(dias, int) or isinstance(dias, bool) or not 1 <= dias <= 365:
                raise ExcepcionError("Cada tope debe ser un número de días entre 1 y 365")
            con.execute("INSERT OR REPLACE INTO excepciones_topes VALUES(?,?)", (severidad, dias))
    auth.audit(actor, "excepciones.topes", "topes", ", ".join(f"{k}={v}" for k, v in sorted(valores.items())))
    return topes()


def _fecha(valor: object) -> date:
    try:
        return date.fromisoformat(str(valor))
    except ValueError as exc:
        raise ExcepcionError("El vencimiento debe tener formato AAAA-MM-DD") from exc


def _validar_plazo(severidad: str, vence: date, desde: date) -> None:
    tope = topes()[severidad]
    if vence <= desde:
        raise ExcepcionError("El vencimiento debe ser posterior a hoy")
    if vence > desde + timedelta(days=tope):
        raise ExcepcionError(f"Para severidad {severidad} el plazo máximo es de {tope} días")


def proponer(actor: str, repository_id: str, hallazgo: dict, motivo: str, vence: str, huella: str | None = None) -> dict:
    initialize()
    if not isinstance(repository_id, str) or not repository_id:
        raise ExcepcionError("Elegí un repositorio del catálogo; las cargas por ZIP no admiten excepciones")
    for campo in ("id", "engine", "rule", "severity"):
        if not isinstance(hallazgo.get(campo), str) or not hallazgo[campo]:
            raise ExcepcionError("Hallazgo inválido")
    severidad = hallazgo["severity"]
    if severidad not in SEVERIDADES:
        raise ExcepcionError("Severidad inválida")
    motivo = str(motivo or "").strip()
    if len(motivo) < 10 or len(motivo) > 1000:
        raise ExcepcionError("El motivo debe tener entre 10 y 1000 caracteres")
    _validar_plazo(severidad, _fecha(vence), _hoy())
    with data.connect() as con:
        previa = con.execute("SELECT id FROM excepciones WHERE repository_id=? AND finding_id=? "
                             "AND state IN ('propuesta','aprobada')", (repository_id, hallazgo["id"])).fetchone()
        if previa:
            raise ExcepcionError("Ya existe una excepción propuesta o vigente para este hallazgo")
        eid = "exc-" + uuid.uuid4().hex[:20]
        con.execute("INSERT INTO excepciones(id,repository_id,finding_id,engine,rule,path,severity,reason,expires,"
                    "state,proposed_by,proposed,huella) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (eid, repository_id, hallazgo["id"], hallazgo["engine"][:60], hallazgo["rule"][:160],
                     str(hallazgo.get("path") or "")[:300], severidad, motivo, str(_fecha(vence)),
                     "propuesta", actor, data.now(), huella))
    auth.audit(actor, "excepcion.propuesta", eid, f"{repository_id} {hallazgo['rule']} vence {vence}")
    return obtener(eid)


def _decidir(actor: str, eid: str, estado: str, nota: str) -> dict:
    initialize()
    actual = obtener(eid)
    if actual is None:
        raise ExcepcionError("Excepción inexistente")
    if actual["state"] != "propuesta":
        raise ExcepcionError("Solo se decide sobre excepciones propuestas")
    if actor == actual["proposed_by"]:
        raise ExcepcionError("Quien propone una excepción no puede decidirla: la decide otra persona")
    if estado == "aprobada":
        _validar_plazo(actual["severity"], _fecha(actual["expires"]), _hoy())
    with data.connect() as con:
        con.execute("UPDATE excepciones SET state=?,decided_by=?,decided=?,decision_note=? "
                    "WHERE id=? AND state='propuesta'", (estado, actor, data.now(), str(nota or "")[:500], eid))
    auth.audit(actor, "excepcion." + estado, eid, f"{actual['repository_id']} {actual['rule']}")
    return obtener(eid)


def aprobar(actor: str, eid: str, nota: str = "") -> dict:
    return _decidir(actor, eid, "aprobada", nota)


def rechazar(actor: str, eid: str, nota: str = "") -> dict:
    return _decidir(actor, eid, "rechazada", nota)


def revocar(actor: str, eid: str, nota: str = "") -> dict:
    initialize()
    actual = obtener(eid)
    if actual is None or actual["state"] != "aprobada":
        raise ExcepcionError("Solo se revocan excepciones aprobadas")
    with data.connect() as con:
        con.execute("UPDATE excepciones SET state='revocada',decided_by=?,decided=?,decision_note=? WHERE id=?",
                    (actor, data.now(), str(nota or "")[:500], eid))
    auth.audit(actor, "excepcion.revocada", eid, actual["rule"])
    return obtener(eid)


def obtener(eid: str) -> dict | None:
    initialize()
    with data.connect() as con:
        fila = con.execute("SELECT * FROM excepciones WHERE id=?", (eid,)).fetchone()
    return _publica(fila) if fila else None


def _publica(fila) -> dict:
    item = dict(fila)
    item["vigente"] = item["state"] == "aprobada" and date.fromisoformat(item["expires"]) >= _hoy()
    item["vencida"] = item["state"] == "aprobada" and not item["vigente"]
    return item


def listado(repository_id: str | None = None, estado: str | None = None) -> list[dict]:
    initialize()
    consulta, args = "SELECT * FROM excepciones WHERE 1=1", []
    if repository_id:
        consulta += " AND repository_id=?"
        args.append(repository_id)
    if estado:
        consulta += " AND state=?"
        args.append(estado)
    with data.connect() as con:
        filas = con.execute(consulta + " ORDER BY proposed DESC LIMIT 500", args).fetchall()
    return [_publica(f) for f in filas]


def vigentes(repository_id: str | None) -> dict[str, dict]:
    """Excepciones aprobadas y no vencidas de un repositorio, por identificador de hallazgo."""
    if not repository_id:
        return {}
    return {e["finding_id"]: e for e in listado(repository_id, "aprobada") if e["vigente"]}


_LITERAL = re.compile(r"(\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')")


def _normalizar(linea: str) -> str:
    """Quita el espacio de formato (sangría, espacios repetidos) y conserva el de los literales:
    cambiar `"abc def"` por `"abc  def"` cambia el valor y debe cambiar la huella."""
    partes = _LITERAL.split(linea)
    for i in range(0, len(partes), 2):
        partes[i] = re.sub(r"\s+", " ", partes[i])
    return "".join(partes).strip()


def huellas(eid: str, findings: list) -> dict[str, str]:
    """Huella de la línea de código de cada hallazgo, por identificador. Sin el ZIP no hay huellas.

    Es el hash de la regla y de la línea marcada, sin espacios de más. Se guarda el hash y no el código:
    en un secreto la línea no se puede guardar, y con el id de por medio el hash no sirve para adivinarlo.
    """
    from .web.informe import estructura
    salida: dict[str, str] = {}
    try:
        with data.open_input(eid) as archivo:
            lineas: dict[str, list[str] | None] = {}
            for f in findings:
                ruta, numero = f.get("path"), f.get("line") or 0
                if not ruta or numero <= 0 or f.get("capability") in ("SCA", "Control no ejecutado"):
                    continue
                if ruta not in lineas:
                    texto = estructura._leer(archivo, ruta)
                    lineas[ruta] = texto.splitlines() if texto else None
                if not lineas[ruta] or numero > len(lineas[ruta]):
                    continue
                normal = _normalizar(lineas[ruta][numero - 1])
                salida[f["id"]] = hashlib.sha256(f"{f['id']}\x00{normal}".encode("utf-8")).hexdigest()[:32]
    except (OSError, ValueError, KeyError):
        return {}
    return salida


def aplicar(repository_id: str | None, findings: list) -> int:
    """Marca los hallazgos con excepción vigente. Devuelve cuántos quedaron exceptuados.

    Si la excepción guarda la huella de la línea, solo se aplica cuando el código actual la confirma: si cambió o no se puede verificar, el hallazgo vuelve a contar."""
    activas = vigentes(repository_id)
    total = 0
    for f in findings:
        excepcion = activas.get(f.get("id"))
        if not excepcion:
            continue
        if excepcion.get("huella") and not f.get("huella"):
            # Sin el código no se puede comprobar que sea el mismo: la excepción no se aplica.
            f["excepcion_sin_efecto"] = "No se pudo verificar el código de la excepción " + excepcion["id"] + " (la fuente ya no está disponible)"
            continue
        if excepcion.get("huella") and excepcion["huella"] != f["huella"]:
            f["excepcion_sin_efecto"] = "El código cambió desde que se aprobó la excepción " + excepcion["id"]
            continue
        f["exceptuado"] = {"id": excepcion["id"], "vence": excepcion["expires"],
                           "aprobada_por": excepcion["decided_by"], "motivo": excepcion["reason"],
                           "sin_huella": not excepcion.get("huella")}
        total += 1
    return total
