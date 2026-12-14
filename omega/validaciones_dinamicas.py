"""Últimos resultados DAST e historial de resúmenes por evaluación."""
import hashlib
import json
import uuid
from collections import Counter

from . import data
from .errores import EntradaInvalida

ADICIONALES = ("inconcluso", "no_aplicable", "error_tecnico")
ESTADOS = ("validado", "descartado", "no_probado", *ADICIONALES)
MAX_RESULTADOS = 200


def _texto(valor: object, largo: int) -> str:
    return str(valor or "")[:largo]


def validar(documento: dict) -> None:
    resultados = documento.get("resultados") if isinstance(documento, dict) else None
    if not isinstance(resultados, list) or len(resultados) > MAX_RESULTADOS:
        raise EntradaInvalida(f"Se espera una lista 'resultados' de hasta {MAX_RESULTADOS} elementos")
    ids = set()
    for r in resultados:
        if not isinstance(r, dict) or r.get("estado") not in ESTADOS:
            raise EntradaInvalida("Cada resultado necesita un estado válido")
        clave = r.get("hallazgo")
        if not isinstance(clave, str) or not clave.strip() or len(clave) > 200 or clave.strip() in ids:
            raise EntradaInvalida("Cada hallazgo necesita un identificador único de hasta 200 caracteres")
        ids.add(clave.strip())
        if r["estado"] in ADICIONALES and not (isinstance(r.get("motivo"), str) and r["motivo"].strip()):
            raise EntradaInvalida("Indicá el motivo del veredicto DAST")


def resumen(resultados: list) -> dict:
    conteo = Counter(r["estado"] for r in resultados)
    return {estado: conteo[estado] for estado in ESTADOS}


def metricas(conteo: dict) -> dict:
    total = sum(conteo.values())
    aplicables = total - conteo["no_aplicable"]
    concluidos = conteo["validado"] + conteo["descartado"]
    return {"total": total, "resumen": conteo, "cobertura": {
        "con_veredicto": concluidos, "aplicables": aplicables, "pendientes": aplicables - concluidos}}


def guardar(evaluation_id: str, documento: dict, *, actor: str | None = None) -> dict:
    validar(documento)
    contenido = json.dumps(documento, sort_keys=True, separators=(",", ":")).encode()
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        return registrar(con, evaluation_id, documento, "api", actor, hashlib.sha256(contenido).hexdigest())


def registrar(con, evaluation_id, documento, origen, actor, sha256):
    """El llamador valida el documento y abre la transacción antes de reemplazar el detalle."""
    ahora = data.now()
    filas = []
    for r in documento["resultados"]:
        peticion = r.get("peticion") if isinstance(r.get("peticion"), dict) else {}
        evidencia = r.get("evidencia") if isinstance(r.get("evidencia"), dict) else {}
        estado_http = evidencia.get("estado_http")
        linea = r.get("linea")
        detalle = r["estado"] if r["estado"] in ADICIONALES else None
        filas.append((uuid.uuid4().hex, evaluation_id, r["hallazgo"].strip(),
                      "no_probado" if detalle else r["estado"],
                      _texto(r.get("motivo"), 300), _texto(peticion.get("metodo"), 10),
                      _texto(peticion.get("ruta"), 500),
                      estado_http if type(estado_http) is int and 100 <= estado_http <= 599 else None,
                      _texto(evidencia.get("fragmento"), 300), _texto(r.get("imagen") or documento.get("imagen"), 200),
                      _texto(r.get("commit") or documento.get("commit"), 64), ahora,
                      _texto(r.get("archivo"), 500), linea if type(linea) is int and 1 <= linea <= 2**63-1 else None,
                      detalle))
    conteo = resumen(documento["resultados"])
    con.execute("DELETE FROM validaciones_dinamicas WHERE evaluation_id=?", (evaluation_id,))
    con.executemany("INSERT INTO validaciones_dinamicas(id,evaluation_id,hallazgo,estado,motivo,metodo,ruta,"
                    "estado_http,fragmento,imagen,commit_sha,registrado_en,archivo,linea,detalle_estado) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", filas)
    con.execute("INSERT INTO dast_historial(evaluation_id,registrado_en,origen,actor,sha256,resumen) "
                "VALUES(?,?,?,?,?,?)", (evaluation_id, ahora, origen, actor, sha256, json.dumps(conteo)))
    return {"evaluation_id": evaluation_id, **metricas(conteo)}


def listar(evaluation_id: str) -> dict:
    with data.connect() as con:
        con.execute("BEGIN")
        filas = con.execute(
            "SELECT hallazgo,COALESCE(detalle_estado,estado) AS estado,motivo,metodo,ruta,estado_http,"
            "fragmento,imagen,commit_sha,registrado_en,archivo,linea "
            "FROM validaciones_dinamicas WHERE evaluation_id=? ORDER BY hallazgo", (evaluation_id,)).fetchall()
        historial = con.execute(
            "SELECT registrado_en,origen,actor,sha256,resumen FROM dast_historial "
            "WHERE evaluation_id=? ORDER BY id DESC LIMIT 10", (evaluation_id,)).fetchall()
    resultados = [dict(f, regla=f["hallazgo"].rsplit("#", 1)[0]) for f in filas]
    return {"evaluation_id": evaluation_id, "resultados": resultados, **metricas(resumen(resultados)),
            "historial": [dict(f, **metricas(json.loads(f["resumen"]))) for f in historial]}
