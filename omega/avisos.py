"""Avisos de hallazgos críticos: alerta en la interfaz y, si se configura, un webhook de salida.

Cuando una evaluación termina (finalizada o parcial) con hallazgos críticos, OMEGA registra un aviso, lo deja en
la auditoría y lo muestra en la interfaz hasta que alguien lo marca como visto. Crítico es lo que lleva el nivel
de riesgo a Alto o Crítico: prioridad P0 (KEV) o P1 (secreto expuesto o EPSS ≥ 10 %), o severidad crítica. Los
hallazgos con excepción vigente no cuentan.

Solo se evalúan las evaluaciones creadas después de activar los avisos, así la primera puesta en marcha no
inunda con el historial. El webhook recibe un resumen (cantidades, repositorio y enlace), nunca código, rutas
ni evidencia. Su URL suele llevar un token (Teams, Slack): no vuelve a la pantalla ni a la auditoría, solo el host.
"""
from __future__ import annotations

import json
import urllib.request
from urllib.parse import urlsplit

from . import auth, config, data, destinos
from .errores import EntradaInvalida

PRIORIDADES_CRITICAS = ("P0", "P1")
INTENTOS = 3


def initialize() -> None:
    with data.connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated TEXT NOT NULL,
          updated_by TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS avisos_criticos(
          evaluation_id TEXT PRIMARY KEY, created TEXT NOT NULL, criticos INTEGER NOT NULL,
          nuevos INTEGER NOT NULL, prioridades TEXT NOT NULL,
          visto_por TEXT, visto TEXT,
          canal TEXT NOT NULL DEFAULT 'sin_canal', intentos INTEGER NOT NULL DEFAULT 0, canal_detalle TEXT NOT NULL DEFAULT '');
        """)
        con.execute("INSERT OR IGNORE INTO settings VALUES('avisos_desde',?,?,'omega')", (data.now(), data.now()))


def _ajuste(con, key: str) -> str | None:
    row = con.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else None


def es_critico(f: dict) -> bool:
    return not f.get("excepcion") and (f.get("priority") in PRIORIDADES_CRITICAS or f.get("severity") == "critica")


def _resumen(eid: str) -> dict | None:
    from .analisis import analyze
    base = analyze(eid)
    if base is None:
        return None
    criticos = [f for f in base["findings"] if es_critico(f)]
    prioridades = {p: sum(f["priority"] == p for f in criticos) for p in PRIORIDADES_CRITICAS}
    prioridades["critica"] = sum(f["severity"] == "critica" for f in criticos)
    return {"criticos": len(criticos), "nuevos": sum(bool(f.get("nuevo")) for f in criticos),
            "prioridades": prioridades}


def detectar(limite: int = 20) -> list[str]:
    """Registra el aviso de las evaluaciones terminadas que todavía no se miraron. Devuelve las que tienen críticos."""
    with data.connect() as con:
        desde = _ajuste(con, "avisos_desde") or ""
        pendientes = [r["id"] for r in con.execute(
            "SELECT id FROM evaluations WHERE state IN ('succeeded','partial') AND created>=? "
            "AND id NOT IN (SELECT evaluation_id FROM avisos_criticos) ORDER BY created LIMIT ?", (desde, limite))]
    con_criticos = []
    for eid in pendientes:
        resumen = _resumen(eid)
        if resumen is None:
            continue
        with data.connect() as con:
            # Sin críticos también se registra (con 0), para no volver a analizar la evaluación.
            con.execute("INSERT OR IGNORE INTO avisos_criticos(evaluation_id,created,criticos,nuevos,prioridades) "
                        "VALUES(?,?,?,?,?)", (eid, data.now(), resumen["criticos"], resumen["nuevos"],
                                               json.dumps(resumen["prioridades"])))
        if resumen["criticos"]:
            con_criticos.append(eid)
            auth.audit("omega", "aviso.critico", eid,
                       f"{resumen['criticos']} críticos, {resumen['nuevos']} nuevos {json.dumps(resumen['prioridades'])}")
    return con_criticos


def _publico(row) -> dict:
    item = dict(row)
    item["prioridades"] = json.loads(item["prioridades"])
    return item


def pendientes() -> list[dict]:
    """Avisos con críticos que nadie marcó como vistos, con el contexto de la evaluación."""
    with data.connect() as con:
        rows = con.execute("SELECT * FROM avisos_criticos WHERE criticos>0 AND visto IS NULL "
                           "ORDER BY created DESC LIMIT 50").fetchall()
    resultado = []
    for row in rows:
        ev = data.get(row["evaluation_id"]) or {}
        resultado.append({**_publico(row), "source_name": ev.get("source_name"), "branch": ev.get("branch"),
                          "repository_id": ev.get("repository_id")})
    return resultado


def de_evaluacion(eid: str) -> dict | None:
    with data.connect() as con:
        row = con.execute("SELECT * FROM avisos_criticos WHERE evaluation_id=?", (eid,)).fetchone()
    return _publico(row) if row else None


def marcar_visto(actor: str, eid: str) -> dict:
    with data.connect() as con:
        cur = con.execute("UPDATE avisos_criticos SET visto_por=?, visto=? WHERE evaluation_id=? AND criticos>0 "
                          "AND visto IS NULL", (actor, data.now(), eid))
    if cur.rowcount != 1:
        raise EntradaInvalida("No hay un aviso pendiente para esa evaluación")
    auth.audit(actor, "aviso.visto", eid)
    return de_evaluacion(eid)


# ---------------------------------------------------------------- canal de salida (webhook)

def _validar_url(url: str) -> str:
    partes = urlsplit(url)
    if partes.scheme != "https" or not partes.hostname or partes.username or partes.password:
        raise EntradaInvalida("La URL del webhook tiene que ser HTTPS y sin usuario ni contraseña")
    if len(url) > 2048:
        raise EntradaInvalida("La URL del webhook es demasiado larga")
    return url


def configuracion() -> dict:
    """Lo que se muestra en Ajustes: nunca la URL completa, que suele llevar un token."""
    with data.connect() as con:
        url = _ajuste(con, "avisos_webhook") or ""
        row = con.execute("SELECT updated,updated_by FROM settings WHERE key='avisos_webhook'").fetchone()
    return {"webhook_configurado": bool(url), "webhook_host": urlsplit(url).hostname or "" if url else "",
            "updated": row["updated"] if row else None, "updated_by": row["updated_by"] if row else None}


def guardar(actor: str, obj: dict) -> dict:
    url = str(obj.get("webhook") or "").strip()
    if url:
        _validar_url(url)
    with data.connect() as con:
        con.execute("INSERT INTO settings VALUES('avisos_webhook',?,?,?) ON CONFLICT(key) DO UPDATE "
                    "SET value=excluded.value,updated=excluded.updated,updated_by=excluded.updated_by",
                    (url, data.now(), actor))
    auth.audit(actor, "ajustes.avisos", "webhook", ("configurado: " + (urlsplit(url).hostname or "")) if url else "quitado")
    return configuracion()


def mensaje(eid: str, aviso: dict) -> dict:
    ev = data.get(eid) or {}
    repo = ev.get("source_name") or eid
    enlace = f"https://{config.PUBLIC_HOST}/v3#live/{eid}" if config.PUBLIC_HOST else None
    p = aviso["prioridades"]
    n = aviso["criticos"]
    texto = (f"OMEGA: {n} hallazgo{'s' if n != 1 else ''} crítico{'s' if n != 1 else ''} en {repo}"
             + (f" ({ev['branch']})" if ev.get("branch") else "")
             + f" · P0 {p.get('P0', 0)}, P1 {p.get('P1', 0)}, severidad crítica {p.get('critica', 0)}"
             + f" · {aviso['nuevos']} nuevos." + (f" {enlace}" if enlace else ""))
    # «text» lo entienden los webhooks entrantes de Slack y Teams; el resto, para integraciones propias.
    return {"text": texto, "tipo": "omega.aviso_critico", "evaluacion": eid, "repositorio": repo,
            "rama": ev.get("branch"), "criticos": aviso["criticos"], "nuevos": aviso["nuevos"],
            "prioridades": p, "enlace": enlace}


def _post(url: str, cuerpo: dict) -> int:
    req = urllib.request.Request(url, data=json.dumps(cuerpo, ensure_ascii=False).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "omega-secops/2"})
    with destinos.opener().open(req, timeout=15) as resp:
        return resp.status


def enviar_pendientes() -> None:
    with data.connect() as con:
        url = _ajuste(con, "avisos_webhook") or ""
        if not url:
            return
        filas = con.execute("SELECT * FROM avisos_criticos WHERE criticos>0 AND canal IN ('sin_canal','error') "
                            "AND intentos<? ORDER BY created LIMIT 10", (INTENTOS,)).fetchall()
    for fila in filas:
        aviso = _publico(fila)
        try:
            estado, detalle = "enviado", f"HTTP {_post(url, mensaje(aviso['evaluation_id'], aviso))}"
        except Exception as exc:  # El detalle no lleva la URL: puede tener un token.
            estado, detalle = "error", type(exc).__name__ + (f" HTTP {exc.code}" if hasattr(exc, "code") else "")
        with data.connect() as con:
            con.execute("UPDATE avisos_criticos SET canal=?, intentos=intentos+1, canal_detalle=? WHERE evaluation_id=?",
                        (estado, detalle, aviso["evaluation_id"]))
        auth.audit("omega", "aviso.webhook", aviso["evaluation_id"], f"{estado} {detalle}")


def background(stop) -> None:
    while not stop.is_set():
        try:
            detectar()
            enviar_pendientes()
        except Exception as exc:
            print("OMEGA avisos:", type(exc).__name__, flush=True)
        stop.wait(60)
