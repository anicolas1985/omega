"""Integración con DefectDojo (API v2): envío de TODOS los hallazgos normalizados de una evaluación.

- Mapeo: tipo de producto configurable → producto «Producto / Componente» del catálogo → engagement por
  repositorio → test por evaluación. Sin catálogo, el producto es «OMEGA sin catalogar».
- Formato: «Generic Findings Import» con id único por hallazgo, severidad, prioridad, capacidad, motor,
  archivo/línea, CVE, paquete, remediación y referencias.
- Modos: «supervisado» (alguien con permiso lo envía desde la evaluación) o «automático» (al terminar).
- El token vive en un Secret montado (/run/omega-defectdojo/token), nunca en la base ni en la UI.
- Independiente de la aprobación editorial de informes.
"""
from __future__ import annotations

import json
import secrets
import urllib.error
import urllib.parse
import urllib.request

from . import config
from . import auth, data, reporting

TOKEN_FILE = config.DEFECTDOJO_TOKEN_FILE
SEVERITY = {"critica": "Critical", "alta": "High", "media": "Medium", "baja": "Low",
            "informativa": "Info", "indeterminada": "Info"}
MODES = ("desactivado", "supervisado", "automatico")


def initialize() -> None:
    with data.connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS defectdojo_scheduled(evaluation_id TEXT PRIMARY KEY, schedule_id TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS defectdojo_config(id INTEGER PRIMARY KEY CHECK(id=1), url TEXT NOT NULL,
          product_type TEXT NOT NULL, mode TEXT NOT NULL, verify_tls INTEGER NOT NULL DEFAULT 1,
          updated TEXT NOT NULL, updated_by TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS defectdojo_sends(id INTEGER PRIMARY KEY AUTOINCREMENT, evaluation_id TEXT NOT NULL,
          state TEXT NOT NULL, findings INTEGER NOT NULL, detail TEXT NOT NULL, requested_by TEXT NOT NULL,
          created TEXT NOT NULL, test_id INTEGER);
        """)


def config() -> dict:
    with data.connect() as con:
        row = con.execute("SELECT * FROM defectdojo_config WHERE id=1").fetchone()
    item = dict(row) if row else {"url": "", "product_type": "OMEGA", "mode": "desactivado", "verify_tls": 1}
    item.pop("id", None)
    item["token_configurado"] = TOKEN_FILE.is_file() and bool(TOKEN_FILE.read_text().strip())
    item["listo"] = bool(item["url"]) and item["token_configurado"] and item["mode"] != "desactivado"
    return item


def save_config(actor: str, obj: dict) -> dict:
    url = str(obj.get("url", "")).strip().rstrip("/")
    parsed = urllib.parse.urlsplit(url)
    if url and (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password):
        raise ValueError("La URL de DefectDojo debe ser https://host[:puerto][/ruta], sin credenciales")
    mode = obj.get("mode")
    if mode not in MODES:
        raise ValueError("Modo inválido")
    product_type = " ".join(str(obj.get("product_type") or "OMEGA").split())[:100] or "OMEGA"
    verify = obj.get("verify_tls", True) is not False
    with data.connect() as con:
        con.execute("INSERT INTO defectdojo_config VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                    "url=excluded.url,product_type=excluded.product_type,mode=excluded.mode,"
                    "verify_tls=excluded.verify_tls,updated=excluded.updated,updated_by=excluded.updated_by",
                    (url, product_type, mode, int(verify), data.now(), actor))
    auth.audit(actor, "ajustes.defectdojo", url or "-", f"modo={mode} tipo={product_type} tls={verify}")
    return config()


def payload(eid: str) -> tuple[dict, dict]:
    """(contexto DefectDojo, documento Generic Findings Import) con todos los hallazgos."""
    analysis = reporting.analyze(eid)
    if analysis is None:
        raise ValueError("Evaluación inexistente")
    ctx = analysis.get("context") or {}
    product = " / ".join(x for x in (ctx.get("product"), ctx.get("component")) if x) or "OMEGA sin catalogar"
    findings = []
    for f in analysis["findings"]:
        if f.get("exceptuado"):
            continue  # Las excepciones viven en OMEGA: a DefectDojo solo van los hallazgos reales.
        description = "\n".join(x for x in (
            f.get("message", ""), f.get("description", ""),
            f"Prioridad OMEGA: {f['priority']} · capacidad {f['capability']} · motor {f['engine']}",
            ("En KEV de CISA" if f.get("en_kev") else ""),
            (f"EPSS: {f['epss']:.3f}" if f.get("epss") is not None else ""),
            f"Evaluación {eid} ({analysis['created']}); evidencia original en OMEGA.") if x)
        item = {"title": (f["rule"] + " · " + (f.get("package") or f.get("path") or ""))[:500],
                "severity": SEVERITY.get(f["severity"], "Info"), "description": description[:5000],
                "unique_id_from_tool": f["id"], "vuln_id_from_tool": f["rule"][:200],
                "file_path": f.get("path") or None, "line": f.get("line"),
                "mitigation": f.get("remediation") or "Analizar con SAE y definir tratamiento.",
                "references": "\n".join(f.get("references") or []) or None,
                "component_name": f.get("package") or None, "component_version": f.get("installed") or None,
                "tags": ["omega", f["priority"].lower(), f["capability"].lower().replace(" ", "-"), f["engine"]]}
        if f.get("cve"):
            item["cve"] = f["cve"]
        findings.append({k: v for k, v in item.items() if v is not None})
    context = {"product_name": product[:255], "engagement_name": ("Repo " + (ctx.get("repository") or "sin catalogar"))[:255],
               "test_title": f"OMEGA {eid} · {analysis['created'][:16]} · {analysis['status']}",
               "institution": ctx.get("institution") or "", "branch": analysis.get("branch") or "Sin registrar"}
    return context, {"findings": findings}


def _multipart(fields: dict, filename: str, content: bytes) -> tuple[bytes, str]:
    boundary = "omega" + secrets.token_hex(16)
    out = bytearray()
    for key, value in fields.items():
        out += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n{value}\r\n").encode()
    out += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
            "Content-Type: application/json\r\n\r\n").encode() + content + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return bytes(out), "multipart/form-data; boundary=" + boundary


def tipo_producto(ctx: dict, cfg: dict) -> str:
    """Tipo de producto de DefectDojo: la institución del repositorio en el catálogo.

    Sin catálogo (o sin institución), usa el valor configurado como respaldo.
    """
    return (ctx.get("institution") or "").strip()[:100] or cfg["product_type"]


def resumen(eid: str) -> dict:
    """Parámetros que se enviarían a DefectDojo, para revisarlos antes del envío (sin token)."""
    cfg = config()
    ctx, document = payload(eid)
    return {"destino": cfg["url"] or "Sin configurar", "modo": cfg["mode"],
            "tipo_producto": tipo_producto(ctx, cfg), "producto": ctx["product_name"],
            "engagement": ctx["engagement_name"], "test": ctx["test_title"], "rama": ctx["branch"],
            "hallazgos": len(document["findings"]), "severidad_minima": "Info", "cerrar_anteriores": False}


def send(eid: str, actor: str, opener=None) -> dict:
    cfg = config()
    if not cfg["listo"]:
        raise ValueError("DefectDojo no está configurado (URL, token en Secret y modo)")
    if data.state(eid) not in ("succeeded", "partial"):
        raise ValueError("Solo se envían evaluaciones finalizadas o parciales")
    ctx, document = payload(eid)
    fields = {"scan_type": "Generic Findings Import", "product_type_name": tipo_producto(ctx, cfg),
              "product_name": ctx["product_name"], "engagement_name": ctx["engagement_name"],
              "test_title": ctx["test_title"], "auto_create_context": "true", "active": "true",
              "verified": "false", "minimum_severity": "Info", "close_old_findings": "false",
              "tags": "omega," + eid}
    body, ctype = _multipart(fields, f"omega-{eid}.json", json.dumps(document, ensure_ascii=False).encode())
    req = urllib.request.Request(cfg["url"] + "/api/v2/import-scan/", data=body, method="POST",
                                 headers={"Authorization": "Token " + TOKEN_FILE.read_text().strip(),
                                          "Content-Type": ctype, "Accept": "application/json"})
    count = len(document["findings"])
    try:
        if opener is None:
            import ssl
            ctxssl = ssl.create_default_context()
            if not cfg["verify_tls"]:
                ctxssl.check_hostname = False
                ctxssl.verify_mode = ssl.CERT_NONE
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctxssl))
        with opener.open(req, timeout=120) as resp:
            answer = json.loads(resp.read() or b"{}")
        state, detail, test_id = "enviado", f"{count} hallazgos importados", answer.get("test") or answer.get("test_id")
    except urllib.error.HTTPError as exc:
        state, detail, test_id = "error", f"HTTP {exc.code}: {exc.read()[:200].decode('utf-8', 'replace')}", None
    except Exception as exc:
        state, detail, test_id = "error", type(exc).__name__ + ": " + str(exc)[:200], None
    with data.connect() as con:
        con.execute("INSERT INTO defectdojo_sends(evaluation_id,state,findings,detail,requested_by,created,test_id) "
                    "VALUES(?,?,?,?,?,?,?)", (eid, state, count, detail[:300], actor, data.now(), test_id))
    auth.audit(actor, "defectdojo." + state, eid, detail[:200])
    return {"state": state, "findings": count, "detail": detail, "test_id": test_id}


def history(eid: str | None = None) -> list[dict]:
    query, args = "SELECT * FROM defectdojo_sends", ()
    if eid:
        query, args = query + " WHERE evaluation_id=?", (eid,)
    with data.connect() as con:
        return [dict(r) for r in con.execute(query + " ORDER BY id DESC LIMIT 100", args)]


def auto_pending() -> list[str]:
    """Evaluaciones terminadas aún no enviadas, para el modo automático."""
    cfg = config()
    if cfg["mode"] == "desactivado" or not cfg["listo"]:
        return []
    # Solo evaluaciones posteriores a la activación del modo automático, y hasta 3 intentos fallidos.
    with data.connect() as con:
        return [r["id"] for r in con.execute(
            "SELECT id FROM evaluations WHERE state IN ('succeeded','partial') AND created>=? AND id NOT IN "
            "(SELECT evaluation_id FROM run_commands WHERE trial=1) AND id NOT IN "
            "(SELECT evaluation_id FROM defectdojo_sends WHERE state='enviado') AND id NOT IN "
            "(SELECT evaluation_id FROM defectdojo_sends WHERE state='error' GROUP BY evaluation_id HAVING count(*)>=3) "
            "AND (?='automatico' OR id IN (SELECT evaluation_id FROM defectdojo_scheduled)) "
            "ORDER BY created LIMIT 5", (cfg.get("updated") or "", cfg["mode"]))]


def background(stop) -> None:
    while not stop.is_set():
        try:
            for eid in auto_pending():
                send(eid, "automatico")
        except Exception as exc:
            print("OMEGA DefectDojo:", type(exc).__name__, flush=True)
        stop.wait(60)
