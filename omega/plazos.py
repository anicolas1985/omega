"""Plazo de remediación por hallazgo y su seguimiento (vencido, por vencer, resuelto) entre evaluaciones.

El plazo corre desde la primera evaluación del repositorio y la rama en la que apareció el hallazgo. Se da por resuelto
cuando una evaluación posterior, en la que corrió el motor que lo encontró, ya no lo trae. Si vuelve a aparecer,
el plazo empieza de nuevo. Sin repositorio del catálogo no hay historia: el plazo corre desde la evaluación misma.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from statistics import median

from . import data

# Política inicial de días por prioridad. La vigente la fija el comité: este es el único lugar donde se define.
PLAZO_DIAS = {"P0": 2, "P1": 7, "P2": 30, "P3": 90, "P4": 180}
# Fracción del plazo transcurrida desde la que un hallazgo figura "por vencer".
POR_VENCER = 0.75
ESTADOS = {"vencido": "Vencido", "por_vencer": "Por vencer", "en_plazo": "En plazo",
           "resuelto": "Resuelto", "exceptuado": "Con excepción vigente"}
# shortcut: se reanalizan las últimas 100 evaluaciones del repositorio en cada consulta (como el panel);
# si se vuelve lento, guardar las huellas por evaluación terminada en una tabla.
HISTORIA = 100


def momento(valor: str) -> datetime:
    m = datetime.fromisoformat(str(valor))
    return m if m.tzinfo else m.replace(tzinfo=timezone.utc)


def serie(repository_id: str | None, branch: str | None = "") -> list[dict]:
    """Evaluaciones terminadas del repositorio y la rama, analizadas sin enriquecer, de la más vieja a la más nueva.

    Cada rama lleva su propia historia: una rama que no trae el hallazgo no lo resuelve en otra.
    """
    if not repository_id:
        return []
    from .analisis import analyze
    with data.connect() as con:
        rows = con.execute("SELECT id FROM evaluation_display WHERE repository_id=? AND coalesce(branch,'')=? "
                           "AND state IN ('succeeded','partial') ORDER BY created DESC LIMIT ?",
                           (repository_id, branch or "", HISTORIA)).fetchall()
    docs = (analyze(r["id"], enrich=False) for r in reversed(rows))
    return [d for d in docs if d]


def recorrer(docs: list[dict]) -> tuple[dict, dict, list]:
    """Recorre las evaluaciones en orden.

    Devuelve: por evaluación, desde cuándo está abierto cada hallazgo; los abiertos al final (id -> (desde, hallazgo));
    y los resueltos, con fecha de detección, de resolución y días que tardó.
    """
    abiertos: dict[str, tuple[str, dict]] = {}
    resueltos: list[dict] = []
    fotos: dict[str, dict] = {}
    for doc in sorted(docs, key=lambda d: d["created"]):
        presentes = {f["id"]: f for f in doc["findings"] if f.get("rule") != "control-no-ejecutado"}
        motores = set(doc["engines"])
        for fid, (desde, f) in list(abiertos.items()):
            # Un motor que no corrió no prueba que el hallazgo se haya corregido.
            if fid not in presentes and motores.intersection(f.get("motores") or [f.get("engine")]):
                del abiertos[fid]
                resueltos.append({"id": fid, "priority": f.get("priority"), "severity": f.get("severity"),
                                  "detectado": desde, "resuelto": doc["created"],
                                  "dias": (momento(doc["created"]) - momento(desde)).total_seconds() / 86400})
        for fid, f in presentes.items():
            abiertos[fid] = (abiertos[fid][0] if fid in abiertos else doc["created"], f)
        fotos[doc["id"]] = {fid: abiertos[fid][0] for fid in presentes}
    return fotos, abiertos, resueltos


def estado(f: dict, ahora: datetime) -> str | None:
    if f.get("excepcion"):
        return "exceptuado"
    if f.get("resuelto"):
        return "resuelto"
    dias = PLAZO_DIAS.get(f.get("priority"))
    if not dias or not f.get("detectado"):
        return None
    transcurrido = (ahora - momento(f["detectado"])).total_seconds() / 86400 / dias
    return "vencido" if transcurrido >= 1 else "por_vencer" if transcurrido >= POR_VENCER else "en_plazo"


def metricas(historias: list[list[dict]], cortes: list[datetime], ahora: datetime | None = None) -> dict:
    """Métricas de remediación sobre una historia por repositorio y rama.

    Tiempo de resolución de los hallazgos que dejaron de aparecer, abiertos al final por severidad y por estado de
    plazo, y la tendencia: abiertos en cada corte, sumando la última evaluación de cada historia hasta ese momento.
    """
    from .analisis import prioritize
    ahora = ahora or datetime.now(timezone.utc)
    resueltos, abiertos, puntos = [], [], []
    for docs in historias:
        for d in docs:
            # El análisis sin enriquecer deja la prioridad pendiente; la resolución por prioridad la necesita.
            if any(f.get("priority") not in PLAZO_DIAS for f in d["findings"]):
                prioritize(d["findings"])
        fotos, finales, res = recorrer(docs)
        resueltos += res
        abiertos += [{**f, "detectado": desde, "resuelto": None} for desde, f in finales.values()]
        puntos.append(sorted((momento(d["created"]), len(fotos[d["id"]])) for d in docs))
    dias = lambda filas: round(median(r["dias"] for r in filas), 1) if filas else None
    estados = Counter(estado(f, ahora) for f in abiertos)
    return {"resueltos": len(resueltos), "mediana_dias_resolucion": dias(resueltos),
            "resolucion_por_prioridad": {p: {"resueltos": len(filas), "mediana_dias": dias(filas)}
                                         for p in PLAZO_DIAS if (filas := [r for r in resueltos if r["priority"] == p])},
            "abiertos": len(abiertos),
            "abiertos_por_severidad": dict(Counter(f.get("severity") for f in abiertos)),
            "plazos": {k: estados[k] for k in ("vencido", "por_vencer", "en_plazo", "exceptuado")},
            "tendencia": [{"fecha": corte.isoformat(),
                           "abiertos": sum(next((n for c, n in reversed(serie) if c <= corte), 0) for serie in puntos)}
                          for corte in cortes]}


def seguir(evaluation: dict, engines: set, findings: list, ahora: datetime | None = None) -> tuple[dict, dict]:
    """Anota el plazo de cada hallazgo y calcula las métricas del repositorio y la rama hasta esta evaluación."""
    conteo, docs = anotar(evaluation, engines, findings, ahora)
    hasta = sorted((d for d in docs if d["created"] <= evaluation["created"]), key=lambda d: d["created"])
    return conteo, metricas([hasta], [momento(d["created"]) for d in hasta[-6:]], ahora)


def anotar(evaluation: dict, engines: set, findings: list, ahora: datetime | None = None) -> tuple[dict, list]:
    """Agrega a cada hallazgo detectado, due_days, vence, plazo_estado y, si se corrigió después, resuelto.

    Devuelve el conteo por estado y las evaluaciones recorridas.
    """
    ahora = ahora or datetime.now(timezone.utc)
    actual = {"id": evaluation["id"], "created": evaluation["created"], "findings": findings, "engines": engines}
    docs = [d for d in serie(evaluation.get("repository_id"), evaluation.get("branch")) if d["id"] != evaluation["id"]] + [actual]
    fotos, _, resueltos = recorrer(docs)
    despues = {(r["id"], r["detectado"]): r["resuelto"] for r in resueltos if r["resuelto"] > evaluation["created"]}
    conteo = {k: 0 for k in ESTADOS}
    for f in findings:
        desde = fotos[evaluation["id"]].get(f["id"], evaluation["created"])
        dias = PLAZO_DIAS.get(f.get("priority"))
        f.update(detectado=desde, due_days=dias, resuelto=despues.get((f["id"], desde)),
                 vence=(momento(desde) + timedelta(days=dias)).isoformat() if dias else None)
        f["plazo_estado"] = estado(f, ahora)
        if f["plazo_estado"]:
            conteo[f["plazo_estado"]] += 1
    return conteo, docs
