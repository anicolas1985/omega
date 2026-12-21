"""Excepciones aprobadas a hallazgos: riesgo aceptado con justificación, aprobador y vencimiento.

Flujo: un analista solicita (estado `pendiente`); un revisor distinto aprueba (`activa`) o la
revoca (`revocada`). Una excepción activa y vigente saca el hallazgo del riesgo y de los conteos,
pero el hallazgo sigue listado en el informe, marcado. Al vencer, vuelve a contar.

La clave es (repositorio, id del hallazgo). El id es estable entre evaluaciones (no depende de la
línea), así que la excepción sobrevive a movimientos de código.
"""
import uuid
from datetime import datetime, timedelta, timezone

from . import auth, data
from .errores import EntradaInvalida

DIAS_MAXIMOS = 180
JUSTIFICACION_MIN = 10
JUSTIFICACION_MAX = 500


def _fecha(valor: str) -> datetime:
    return datetime.fromisoformat(valor)


def _exigir(rol: str, permiso: str) -> None:
    if permiso not in auth.permissions(rol):
        raise auth.AuthError(f"Se necesita el permiso «{permiso}» para esta acción")


def _fila(con, excepcion_id: str) -> dict:
    fila = con.execute("SELECT * FROM excepciones_hallazgo WHERE id=?", (excepcion_id,)).fetchone()
    if fila is None:
        raise EntradaInvalida("La excepción no existe")
    return dict(fila)


def solicitar(actor: str, rol: str, repository_id: str, finding: dict, justificacion: object,
              dias: object) -> dict:
    """Crea una solicitud pendiente. No la aplica hasta que la apruebe otra persona."""
    _exigir(rol, "evaluar")
    if not isinstance(justificacion, str) or not (JUSTIFICACION_MIN <= len(justificacion.strip()) <= JUSTIFICACION_MAX):
        raise EntradaInvalida(f"La justificación debe tener entre {JUSTIFICACION_MIN} y {JUSTIFICACION_MAX} caracteres")
    if isinstance(dias, bool) or not isinstance(dias, int) or not 1 <= dias <= DIAS_MAXIMOS:
        raise EntradaInvalida(f"El vencimiento debe ser entre 1 y {DIAS_MAXIMOS} días")
    ahora = datetime.now(timezone.utc)
    with data.connect() as con:
        existente = con.execute(
            "SELECT id FROM excepciones_hallazgo WHERE repository_id=? AND finding_id=? AND estado IN ('pendiente','activa')",
            (repository_id, finding["id"])).fetchone()
        if existente:
            raise EntradaInvalida("Ya hay una solicitud pendiente o activa para este hallazgo")
        excepcion_id = uuid.uuid4().hex
        con.execute(
            "INSERT INTO excepciones_hallazgo VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (excepcion_id, repository_id, finding["id"], str(finding.get("rule") or "")[:200],
             str(finding.get("path") or "")[:300], justificacion.strip(), actor, ahora.isoformat(),
             None, None, (ahora + timedelta(days=dias)).isoformat(), "pendiente", None, None))
    auth.audit(actor, "excepcion.solicitar", repository_id, f"{finding['id']} {dias} días")
    return {"id": excepcion_id}


def aprobar(actor: str, rol: str, excepcion_id: str) -> None:
    _exigir(rol, "aprobar")
    with data.connect() as con:
        fila = _fila(con, excepcion_id)
        if fila["estado"] != "pendiente":
            raise EntradaInvalida("Solo se aprueban solicitudes pendientes")
        if fila["solicitado_por"] == actor:
            raise EntradaInvalida("Quien solicita no puede aprobar su propia excepción")
        if _fecha(fila["vence"]) <= datetime.now(timezone.utc):
            raise EntradaInvalida("La solicitud ya venció; hay que pedir una nueva")
        con.execute("UPDATE excepciones_hallazgo SET estado='activa', aprobado_por=?, aprobado_en=? WHERE id=?",
                    (actor, data.now(), excepcion_id))
    auth.audit(actor, "excepcion.aprobar", fila["repository_id"], fila["finding_id"])


def revocar(actor: str, rol: str, excepcion_id: str) -> None:
    _exigir(rol, "aprobar")
    with data.connect() as con:
        fila = _fila(con, excepcion_id)
        if fila["estado"] not in ("pendiente", "activa"):
            raise EntradaInvalida("La excepción ya está revocada")
        con.execute("UPDATE excepciones_hallazgo SET estado='revocada', revocado_por=?, revocado_en=? WHERE id=?",
                    (actor, data.now(), excepcion_id))
    auth.audit(actor, "excepcion.revocar", fila["repository_id"], fila["finding_id"])


def listar(repository_id: str | None = None) -> list[dict]:
    sql = "SELECT * FROM excepciones_hallazgo"
    params: tuple = ()
    if repository_id:
        sql += " WHERE repository_id=?"
        params = (repository_id,)
    with data.connect() as con:
        return [dict(r) for r in con.execute(sql + " ORDER BY solicitado_en DESC", params).fetchall()]


def vigentes(repository_id: str) -> dict[str, dict]:
    """Excepciones activas y no vencidas del repositorio, por id de hallazgo."""
    ahora = datetime.now(timezone.utc).isoformat()
    with data.connect() as con:
        filas = con.execute(
            "SELECT * FROM excepciones_hallazgo WHERE repository_id=? AND estado='activa' AND vence>?",
            (repository_id, ahora)).fetchall()
    return {f["finding_id"]: dict(f) for f in filas}


def aplicar(findings: list, repository_id: str | None) -> list:
    """Marca los hallazgos excepcionados y devuelve los que siguen contando para el riesgo."""
    if not repository_id:
        for f in findings:
            f["excepcion"] = None
        return findings
    excepciones = vigentes(repository_id)
    activos = []
    for f in findings:
        # `_id_anterior`: id con el formato previo a la estabilización (ruta, línea y CWE o commit), para que
        # sigan valiendo las excepciones aprobadas antes. Solo lo traen las filas de `unir_sast` y `unir_secretos`.
        exc = excepciones.get(f["id"]) or excepciones.get(f.get("_id_anterior"))
        if exc is None:
            f["excepcion"] = None
            activos.append(f)
        else:
            f["excepcion"] = {"id": exc["id"], "justificacion": exc["justificacion"],
                              "aprobado_por": exc["aprobado_por"], "vence": exc["vence"]}
    return activos
