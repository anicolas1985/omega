"""Resultados de la validación dinámica (DAST) por evaluación.

El arnés del pod sellado produce un documento con un veredicto por hallazgo. Esta capa lo guarda
y lo devuelve a la interfaz. Cada corrida reemplaza la anterior de la misma evaluación.
"""
import uuid
from datetime import datetime, timezone

from . import data
from .errores import EntradaInvalida

ESTADOS = ("validado", "descartado", "no_probado")
MAX_RESULTADOS = 200


def _texto(valor: object, largo: int) -> str:
    return str(valor or "")[:largo]


def _linea(valor: object) -> int | None:
    return valor if isinstance(valor, int) and valor >= 1 else None


def guardar(evaluation_id: str, documento: dict) -> dict:
    """Reemplaza los resultados DAST de la evaluación por los del documento del arnés."""
    resultados = documento.get("resultados") if isinstance(documento, dict) else None
    if not isinstance(resultados, list) or len(resultados) > MAX_RESULTADOS:
        raise EntradaInvalida(f"Se espera una lista 'resultados' de hasta {MAX_RESULTADOS} elementos")
    filas = []
    ahora = datetime.now(timezone.utc).isoformat()
    for r in resultados:
        if not isinstance(r, dict) or r.get("estado") not in ESTADOS or not r.get("hallazgo"):
            raise EntradaInvalida("Cada resultado necesita 'hallazgo' y un 'estado' válido")
        peticion = r.get("peticion") if isinstance(r.get("peticion"), dict) else {}
        evidencia = r.get("evidencia") if isinstance(r.get("evidencia"), dict) else {}
        estado_http = evidencia.get("estado_http")
        filas.append((uuid.uuid4().hex, evaluation_id, _texto(r["hallazgo"], 200), r["estado"],
                      _texto(r.get("motivo"), 300), _texto(peticion.get("metodo"), 10),
                      _texto(peticion.get("ruta"), 500),
                      estado_http if isinstance(estado_http, int) else None,
                      _texto(evidencia.get("fragmento"), 300), _texto(r.get("imagen") or documento.get("imagen"), 200),
                      _texto(r.get("commit") or documento.get("commit"), 64), ahora,
                      _texto(r.get("archivo"), 500), _linea(r.get("linea"))))
    with data.connect() as con:
        con.execute("BEGIN")
        try:
            con.execute("DELETE FROM validaciones_dinamicas WHERE evaluation_id=?", (evaluation_id,))
            con.executemany("INSERT INTO validaciones_dinamicas(id,evaluation_id,hallazgo,estado,motivo,metodo,ruta,"
                            "estado_http,fragmento,imagen,commit_sha,registrado_en,archivo,linea) "
                            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", filas)
            con.execute("COMMIT")
        except Exception:
            con.execute("ROLLBACK")
            raise
    resumen = {e: sum(f[3] == e for f in filas) for e in ESTADOS}
    return {"evaluation_id": evaluation_id, "total": len(filas), "resumen": resumen}


def listar(evaluation_id: str) -> dict:
    with data.connect() as con:
        filas = con.execute(
            "SELECT hallazgo,estado,motivo,metodo,ruta,estado_http,fragmento,imagen,commit_sha,registrado_en,archivo,linea "
            "FROM validaciones_dinamicas WHERE evaluation_id=? ORDER BY hallazgo", (evaluation_id,)).fetchall()
    resultados = [dict(f, regla=f["hallazgo"].rsplit("#", 1)[0]) for f in filas]
    return {"evaluation_id": evaluation_id,
            "resultados": resultados,
            "resumen": {e: sum(r["estado"] == e for r in resultados) for e in ESTADOS}}
