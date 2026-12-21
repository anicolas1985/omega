"""Avisos de hallazgos críticos: alerta en la interfaz y, si se configura, un webhook de salida.

Cuando una evaluación termina (finalizada o parcial) con hallazgos críticos, OMEGA registra un aviso, lo deja en
la auditoría y lo muestra en la interfaz hasta que alguien lo marca como visto. Crítico es lo que lleva el nivel
de riesgo a Alto o Crítico: prioridad P0 (KEV) o P1 (secreto expuesto o EPSS ≥ 10 %), o severidad crítica. Los
hallazgos con excepción vigente no cuentan.

Solo se evalúan las evaluaciones creadas después de activar los avisos, así la primera puesta en marcha no
inunda con el historial. El webhook recibe un resumen (cantidades, repositorio y enlace), nunca código, rutas
ni evidencia. Su URL suele llevar un token (Teams, Slack): no vuelve a la pantalla ni a la auditoría, solo el host.

Con la bóveda disponible, la URL se guarda cifrada con age (alias reservado ALIAS_AVISOS, uso «avisos») y en
`settings` queda solo la referencia «boveda:<alias>». Sin bóveda (Docker local) se guarda en claro, con aviso al
arrancar. Un valor ya migrado nunca vuelve a texto claro: si no se puede leer, no se envía nada (falla cerrada).
"""
from __future__ import annotations

import json
import sys
import urllib.request
from urllib.parse import urlsplit

from . import auth, boveda, config, data, destinos
from .errores import EntradaInvalida

PRIORIDADES_CRITICAS = ("P0", "P1")
INTENTOS = 3
CLAVE_WEBHOOK = "avisos_webhook"
REFERENCIA = "boveda:"


class WebhookNoDisponible(RuntimeError):
    """El webhook está en la bóveda y no se pudo leer. El mensaje no lleva datos sensibles."""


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


def _guardado(con) -> str:
    """Lo que hay en settings: vacío, una URL en claro (sin bóveda) o la referencia «boveda:<alias>»."""
    return _ajuste(con, CLAVE_WEBHOOK) or ""


def _alias_de(guardado: str) -> str | None:
    return guardado[len(REFERENCIA):] if guardado.startswith(REFERENCIA) else None


def _url(guardado: str) -> str:
    """URL del webhook. Con referencia la lee de la bóveda; si no puede, falla cerrada (nunca cae a otra URL)."""
    alias = _alias_de(guardado)
    if alias is None:
        return guardado
    if alias != boveda.ALIAS_AVISOS:
        raise WebhookNoDisponible("referencia de webhook desconocida")
    try:
        return boveda.valor(alias, uso=boveda.USO_AVISOS)[0]
    except Exception as exc:  # El motivo es el tipo de error: el mensaje de age no se propaga.
        raise WebhookNoDisponible("no se pudo leer el webhook de la bóveda (" + type(exc).__name__ + ")") from None


def configuracion() -> dict:
    """Lo que se muestra en Ajustes: nunca la URL completa, que suele llevar un token."""
    with data.connect() as con:
        guardado = _guardado(con)
        row = con.execute("SELECT updated,updated_by FROM settings WHERE key=?", (CLAVE_WEBHOOK,)).fetchone()
    try:
        url = _url(guardado) if guardado else ""
    except WebhookNoDisponible:
        url = ""
    return {"webhook_configurado": bool(guardado), "webhook_host": urlsplit(url).hostname or "" if url else "",
            "en_boveda": _alias_de(guardado) is not None,
            "updated": row["updated"] if row else None, "updated_by": row["updated_by"] if row else None}


def _fijar(valor: str, actor: str | None = None, esperado: str | None = None) -> None:
    """Escribe el ajuste. Con `esperado` solo cambia si sigue valiendo eso (migración) y conserva quién y cuándo.

    Pisar una URL en claro no alcanza para sacarla de la base: SQLite deja la copia vieja en páginas libres y en el WAL.
    Por eso se sobrescribe lo borrado (secure_delete) y se vuelca y trunca el WAL.
    """
    with data.connect() as con:
        con.execute("PRAGMA secure_delete=ON")
        if actor is None:
            con.execute("UPDATE settings SET value=? WHERE key=? AND value=?", (valor, CLAVE_WEBHOOK, esperado))
        else:
            con.execute("INSERT INTO settings VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE "
                        "SET value=excluded.value,updated=excluded.updated,updated_by=excluded.updated_by",
                        (CLAVE_WEBHOOK, valor, data.now(), actor))
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def _a_boveda(actor: str, url: str) -> None:
    """Escribe la URL en la bóveda y comprueba que se puede leer de vuelta. Lanza SinBoveda si no hay bóveda."""
    boveda.definir(actor, {"alias": boveda.ALIAS_AVISOS, "kind": "generic", "value": url,
                           "source_match": boveda.USO_AVISOS}, interno=True)
    if boveda.valor(boveda.ALIAS_AVISOS, uso=boveda.USO_AVISOS)[0] != url:
        raise boveda.SinBoveda("La bóveda no devolvió el valor guardado")


def _quitar_de_boveda(actor: str) -> None:
    try:
        boveda.borrar(actor, boveda.ALIAS_AVISOS, boveda.ALIAS_AVISOS, interno=True)
    except KeyError:
        pass
    except Exception as exc:  # Sin bóveda se limpia igual `settings`; la entrada cifrada queda y se avisa.
        print("OMEGA avisos: AVISO no se pudo quitar el webhook de la bóveda (" + type(exc).__name__ + ")",
              file=sys.stderr, flush=True)


def guardar(actor: str, obj: dict) -> dict:
    url = str(obj.get("webhook") or "").strip()
    if url:
        _validar_url(url)
    with data.connect() as con:
        previo = _guardado(con)
    if not url:
        valor = ""
        if _alias_de(previo):
            _quitar_de_boveda(actor)
    else:
        try:
            _a_boveda(actor, url)
            valor = REFERENCIA + boveda.ALIAS_AVISOS
        except boveda.SinBoveda:
            if _alias_de(previo):
                # Ya estaba en la bóveda: nunca se baja a texto claro.
                raise
            valor = url
            print("OMEGA avisos: AVISO el webhook se guarda en CLARO (sin bóveda disponible)", file=sys.stderr, flush=True)
    _fijar(valor, actor)
    auth.audit(actor, "ajustes.avisos", "webhook", ("configurado: " + (urlsplit(url).hostname or "")) if url else "quitado")
    return configuracion()


def migrar_a_boveda() -> str:
    """Pasa a la bóveda la URL que haya en claro. Idempotente y a prueba de cortes.

    Primero escribe en la bóveda y comprueba que se lee; recién entonces cambia `settings` por la referencia (y solo
    si el valor sigue siendo el mismo). Ante cualquier falla deja `settings` como estaba. Devuelve el estado:
    sin_valor, en_boveda, migrado, sin_boveda o error.
    """
    with data.connect() as con:
        guardado = _guardado(con)
    if not guardado:
        return "sin_valor"
    if _alias_de(guardado):
        return "en_boveda"
    try:
        _a_boveda("omega", guardado)
    except boveda.SinBoveda:
        return "sin_boveda"
    except Exception:
        return "error"
    _fijar(REFERENCIA + boveda.ALIAS_AVISOS, esperado=guardado)
    return "migrado"


def revisar_arranque() -> None:
    """Migra el webhook en claro y avisa en el log de arranque del Core (no en el SIEM) cómo quedó."""
    estado = migrar_a_boveda()
    if estado == "migrado":
        print("OMEGA avisos: el webhook que estaba en claro se pasó a la bóveda", flush=True)
    elif estado == "sin_boveda":
        print("OMEGA avisos: AVISO la URL del webhook se guarda en CLARO (sin bóveda ni identidad age disponibles)", flush=True)
    elif estado == "error":
        print("OMEGA avisos: ERROR no se pudo pasar el webhook a la bóveda; queda en claro hasta resolverlo", flush=True)
    elif estado == "en_boveda":
        try:
            _url(_guardado_actual())
        except WebhookNoDisponible as exc:
            print("OMEGA avisos: ERROR %s; no se enviarán avisos hasta revisar la bóveda y la identidad age "
                  "(o volver a cargar el webhook)" % exc, flush=True)


def _guardado_actual() -> str:
    with data.connect() as con:
        return _guardado(con)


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
        guardado = _guardado(con)
        if not guardado:
            return
        filas = con.execute("SELECT * FROM avisos_criticos WHERE criticos>0 AND canal IN ('sin_canal','error') "
                            "AND intentos<? ORDER BY created LIMIT 10", (INTENTOS,)).fetchall()
    if not filas:
        return
    try:
        url = _url(guardado)
    except WebhookNoDisponible as exc:
        # Falla cerrada: no se envía ni se cuenta el intento, y no hay otra URL a la que caer.
        print("OMEGA avisos: ERROR %s; avisos sin enviar" % exc, file=sys.stderr, flush=True)
        return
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
