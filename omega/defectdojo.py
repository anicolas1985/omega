"""Integración con DefectDojo (API v2): envío de TODOS los hallazgos normalizados de una evaluación.

- Mapeo, todo desde el catálogo: institución → tipo de producto; «Producto / Componente» → producto;
  repositorio → engagement; evaluación → test. OMEGA figura solo como quien detectó el hallazgo, nunca como
  producto ni dueño: sin repositorio catalogado no se envía (el modo automático lo retiene hasta completarlo).
- Formato: «Generic Findings Import» con id único por hallazgo, severidad, prioridad, capacidad, motor,
  archivo/línea, CVE, paquete, remediación y referencias.
- Modos: «supervisado» (alguien con permiso lo envía desde la evaluación) o «automático» (al terminar).
- El token vive en un Secret montado (/run/omega-defectdojo/token), nunca en la base ni en la UI.
- Trazabilidad en el test: rama (branch_tag), commit, versión declarada en el código (archivo VERSION),
  evaluación (build_id) y fecha; en el engagement, la URL del repositorio. Un ZIP sin Git no trae commit: la
  rama sale de lo declarado o del nombre «repositorio-rama.zip». Rama productiva declarada → ambiente Production.
- DefectDojo es donde se gestiona la aceptación de riesgo de cada hallazgo. La aprobación de informes con
  cuatro ojos vive en OMEGA (informes_guardados.py) y es independiente de este envío.
"""
from __future__ import annotations

import json
import re
import secrets
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request

from . import config
from . import analisis, auth, catalog, data, destinos, gate
from .errores import EntradaInvalida

TOKEN_FILE = config.DEFECTDOJO_TOKEN_FILE
SEVERITY = {"critica": "Critical", "alta": "High", "media": "Medium", "baja": "Low",
            "informativa": "Info", "indeterminada": "Info"}
MODES = ("desactivado", "supervisado", "automatico")
FECHA = re.compile(r"\d{4}-\d{2}-\d{2}")
DETECTOR = "detectado-por-omega"
TIPO_POR_DEFECTO = "Aplicaciones"
SIN_RAMA = "Rama declarada (o subir el ZIP con el nombre repositorio-rama.zip)"
NO_DISPONIBLE = "No disponible"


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


def _nombre_de_la_carga(eid: str) -> str:
    """Nombre del repositorio tomado de la carga: «pagos-api.zip» → «pagos-api»."""
    from . import data as _data
    nombre = str((_data.get(eid) or {}).get("source_name") or "").strip()
    base = nombre[:-4] if nombre.lower().endswith(".zip") else nombre
    return base.strip()[:120]


def config() -> dict:
    with data.connect() as con:
        row = con.execute("SELECT * FROM defectdojo_config WHERE id=1").fetchone()
    item = dict(row) if row else {"url": "", "product_type": "", "mode": "desactivado", "verify_tls": 1}
    item.pop("id", None)
    item["verify_tls"] = 1  # También para preferencias antiguas.
    item["token_configurado"] = TOKEN_FILE.is_file() and bool(TOKEN_FILE.read_text().strip())
    item["listo"] = bool(item["url"]) and item["token_configurado"] and item["mode"] != "desactivado"
    return item


def _validar_destino_literal(parsed) -> None:
    """Rechaza al guardar una IP interna o de metadata; los nombres se validan al conectar, tras resolverlos."""
    import ipaddress
    try:
        ipaddress.ip_address(parsed.hostname.strip("[]"))
    except ValueError:
        return
    try:
        destinos.resolver_seguro(parsed.hostname, parsed.port or 443)
    except destinos.DestinoProhibido as exc:
        raise EntradaInvalida("La URL de DefectDojo apunta a un destino no permitido: " + str(exc)) from None


def save_config(actor: str, obj: dict) -> dict:
    url = str(obj.get("url", "")).strip().rstrip("/")
    parsed = urllib.parse.urlsplit(url)
    if url and (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password):
        raise EntradaInvalida("La URL de DefectDojo debe ser https://host[:puerto][/ruta], sin credenciales")
    if url:
        _validar_destino_literal(parsed)
    mode = obj.get("mode")
    if mode not in MODES:
        raise EntradaInvalida("Modo inválido")
    if obj.get("verify_tls", True) not in (True, 1):
        raise EntradaInvalida("La verificación TLS es obligatoria")
    product_type = str(obj.get("product_type") or "").strip()[:100]
    with data.connect() as con:
        con.execute("INSERT INTO defectdojo_config VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                    "url=excluded.url,product_type=excluded.product_type,mode=excluded.mode,"
                    "verify_tls=excluded.verify_tls,updated=excluded.updated,updated_by=excluded.updated_by",
                    (url, product_type, mode, 1, data.now(), actor))
    auth.audit(actor, "ajustes.defectdojo", url or "-", f"modo={mode} tls=True")
    return config()


def payload(eid: str) -> tuple[dict, dict]:
    """(contexto DefectDojo, documento Generic Findings Import) con todos los hallazgos."""
    analysis = analisis.analyze(eid)
    if analysis is None:
        raise EntradaInvalida("Evaluación inexistente")
    ctx = analysis.get("context") or {}
    nombre = _nombre_de_la_carga(eid)
    findings = []
    for f in analysis["findings"]:
        description = "\n".join(x for x in (
            f.get("message", ""), f.get("description", ""),
            f"Prioridad: {f['priority']} · capacidad {f['capability']} · herramienta {f['engine']}",
            ("En KEV de CISA" + (" · usada en ransomware" if f.get("ransomware") else "") if f.get("en_kev") else ""),
            (f"EPSS: {f['epss']:.3f}" if f.get("epss") is not None else ""),
            f"Detectado por OMEGA · evaluación {eid} ({analysis['created']}).") if x)
        item = {"title": (f["rule"] + " · " + (f.get("package") or f.get("path") or ""))[:500],
                "severity": SEVERITY.get(f["severity"], "Info"), "description": description[:5000],
                "unique_id_from_tool": f["id"], "vuln_id_from_tool": f["rule"][:200],
                "file_path": f.get("path") or None, "line": f.get("line"),
                "mitigation": f.get("remediation") or "Analizar con SAE y definir tratamiento.",
                "references": "\n".join(f.get("references") or []) or None,
                "component_name": f.get("package") or None, "component_version": f.get("installed") or None,
                "tags": [f["priority"].lower(), f["capability"].lower().replace(" ", "-"), f["engine"], DETECTOR]}
        if f.get("cve"):
            item["cve"] = f["cve"]
        item.update(explotacion(f))
        findings.append({k: v for k, v in item.items() if v is not None})
    traza = trazabilidad(eid)
    branch = traza["rama"] or "Sin registrar"
    context = {"product_name": nombre[:255],
               "engagement_name": ("Repo " + nombre)[:255] if nombre else "",
               "test_title": f"Análisis {analysis['created'][:16]} · rama {branch} · {analysis['status']}"[:255],
               "institution": tipo_producto(), "branch": branch, "trazabilidad": traza,
               "faltantes": [] if traza["rama"] else [SIN_RAMA]}
    return context, {"findings": findings}


def campos_de_trazabilidad(traza: dict) -> dict:
    """Campos de import-scan: los del test (rama, commit, build, versión, fecha) y la URL del engagement."""
    fields = {"branch_tag": traza["rama"][:150], "build_id": traza["build_id"][:150], "scan_date": traza["fecha"]}
    for clave, campo, largo in (("commit", "commit_hash", 150), ("version", "version", 100),
                                ("url", "source_code_management_uri", 600), ("ambiente", "environment", 200)):
        if traza.get(clave):
            fields[campo] = traza[clave][:largo]
    return {k: v for k, v in fields.items() if v}


def explotacion(f: dict) -> dict:
    """Campos de inteligencia de explotación de DefectDojo. DefectDojo no los consulta: los completa quien envía."""
    out: dict = {}
    if f.get("en_kev"):
        out["known_exploited"] = True
        out["ransomware_used"] = bool(f.get("ransomware"))
        if FECHA.fullmatch(str(f.get("kev_fecha") or "")[:10]):
            out["kev_date"] = str(f["kev_fecha"])[:10]
    for origen, destino in (("epss", "epss_score"), ("epss_percentil", "epss_percentile")):
        valor = f.get(origen)
        if isinstance(valor, (int, float)) and not isinstance(valor, bool) and 0 <= valor <= 1:
            out[destino] = round(float(valor), 5)
    return out


def _multipart(fields: dict, filename: str, content: bytes) -> tuple[bytes, str]:
    boundary = "omega" + secrets.token_hex(16)
    out = bytearray()
    for key, value in fields.items():
        out += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n{value}\r\n").encode()
    out += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
            "Content-Type: application/json\r\n\r\n").encode() + content + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return bytes(out), "multipart/form-data; boundary=" + boundary


def tipo_producto() -> str:
    """Tipo de producto de DefectDojo: el configurado en Ajustes; por defecto «Aplicaciones»."""
    return (config().get("product_type") or TIPO_POR_DEFECTO).strip()[:100]


def faltantes_de(eid: str) -> list[str]:
    """Lo que falta para enviar la evaluación: solo la rama declarada (el envío ya no depende del catálogo)."""
    return [] if trazabilidad(eid)["rama"] else [SIN_RAMA]


def _rama_del_archivo(nombre: str, repositorio: str) -> str:
    """«pagos-api-release.zip» con el repositorio «pagos-api» → «release» (así nombra GitLab sus descargas)."""
    base = nombre.strip()
    if not base.lower().endswith(".zip") or not repositorio:
        return ""
    base = base[:-4]
    prefijo = repositorio.strip() + "-"
    if base.lower().startswith(prefijo.lower()) and len(base) > len(prefijo):
        rama = base[len(prefijo):]
        return rama if len(rama) <= 160 and not any(ord(c) < 32 for c in rama) else ""
    return ""


def trazabilidad(eid: str) -> dict:
    """De dónde salió el código evaluado: rama, commit, URL, versión declarada, evaluación, fecha y ambiente."""
    with data.connect() as con:
        row = con.execute(
            "SELECT e.created, e.branch, e.source_name, e.repository_id, e.repository, r.repository AS url, "
            "r.revision, r.requested_ref, v.version, v.origen AS version_origen FROM evaluation_display e "
            "LEFT JOIN input_revisions r ON r.input_id=e.input_id LEFT JOIN input_versions v ON v.input_id=e.input_id "
            "WHERE e.id=?", (eid,)).fetchone()
    if row is None:
        raise EntradaInvalida("Evaluación inexistente")
    rama, origen = (row["branch"] or "").strip(), "declarada"
    if not rama and row["requested_ref"]:
        rama, origen = row["requested_ref"].strip(), "pedida al proveedor Git"
    if not rama:
        rama, origen = _rama_del_archivo(row["source_name"] or "", row["repository"] or ""), "nombre del archivo"
    productiva = catalog.production_branches().get(row["repository_id"]) if row["repository_id"] else None
    return {"repository_id": row["repository_id"], "rama": rama, "rama_origen": origen if rama else "",
            "commit": row["revision"] or "", "url": row["url"] or "", "version": row["version"] or "",
            "version_origen": row["version_origen"] or "", "build_id": eid, "fecha": (row["created"] or "")[:10],
            "ambiente": "Production" if rama and productiva and rama == productiva else ""}


def resumen(eid: str) -> dict:
    """Parámetros que se enviarían a DefectDojo, para revisarlos antes del envío (sin token)."""
    cfg = config()
    ctx, document = payload(eid)
    return {"destino": cfg["url"] or "Sin configurar", "modo": cfg["mode"],
            "tipo_producto": tipo_producto() or "Sin definir", "producto": ctx["product_name"] or "Sin definir",
            "engagement": ctx["engagement_name"] or "Sin definir", "test": ctx["test_title"],
            "rama": ctx["branch"] + (f" ({ctx['trazabilidad']['rama_origen']})" if ctx["trazabilidad"]["rama_origen"] else ""),
            "commit": ctx["trazabilidad"]["commit"] or NO_DISPONIBLE + " (archivo sin Git)",
            "url_repositorio": ctx["trazabilidad"]["url"] or NO_DISPONIBLE,
            "version": (ctx["trazabilidad"]["version"] + " (" + ctx["trazabilidad"]["version_origen"] + ")"
                        if ctx["trazabilidad"]["version"] else NO_DISPONIBLE),
            "build_id": ctx["trazabilidad"]["build_id"], "fecha_escaneo": ctx["trazabilidad"]["fecha"],
            "ambiente": ctx["trazabilidad"]["ambiente"] or "Development (el que usa DefectDojo por defecto)",
            "detectado_por": "OMEGA", "hallazgos": len(document["findings"]), "severidad_minima": "Info",
            "cerrar_anteriores": False, "faltantes": ctx["faltantes"]}


def send(eid: str, actor: str, opener=None) -> dict:
    cfg = config()
    if not cfg["listo"]:
        raise EntradaInvalida("DefectDojo no está configurado (URL, token en Secret y modo)")
    if data.state(eid) not in ("succeeded", "partial"):
        raise EntradaInvalida("Solo se envían evaluaciones finalizadas o parciales")
    ctx, document = payload(eid)
    if ctx["faltantes"]:
        raise EntradaInvalida("Faltan datos para enviar a DefectDojo: " + "; ".join(ctx["faltantes"]))
    fields = {"scan_type": "Generic Findings Import", "product_type_name": tipo_producto(),
              "product_name": ctx["product_name"], "engagement_name": ctx["engagement_name"],
              "test_title": ctx["test_title"], "auto_create_context": "true", "active": "true",
              "verified": "false", "minimum_severity": "Info", "close_old_findings": "false",
              "tags": DETECTOR + "," + eid}
    fields.update(campos_de_trazabilidad(ctx["trazabilidad"]))
    # Spec v1 §6: nada sale hacia DefectDojo si el gate encuentra un secreto en claro. Sin OPA no se envía.
    try:
        bloqueo = gate.evaluar({"kind": "run", "defectdojo": {"campos": fields, "documento": document}})
    except gate.ErrorGate as exc:
        bloqueo = [str(exc)]
    if bloqueo:
        return _registrar(eid, actor, "error", len(document["findings"]),
                          "Bloqueado por el gate OPA, no se envió: " + "; ".join(bloqueo), None)
    body, ctype = _multipart(fields, f"omega-{eid}.json", json.dumps(document, ensure_ascii=False).encode())
    req = urllib.request.Request(cfg["url"] + "/api/v2/import-scan/", data=body, method="POST",
                                 headers={"Authorization": "Token " + TOKEN_FILE.read_text().strip(),
                                          "Content-Type": ctype, "Accept": "application/json"})
    count = len(document["findings"])
    try:
        if opener is None:
            import ssl
            ctxssl = ssl.create_default_context()
            ca = Path("/run/omega-dojo-ca/ca.crt")
            if ca.is_file():
                ctxssl.load_verify_locations(cafile=str(ca))
            opener = destinos.opener(context=ctxssl)
        with opener.open(req, timeout=120) as resp:
            answer = json.loads(resp.read() or b"{}")
        state, detail, test_id = "enviado", f"{count} hallazgos importados", answer.get("test") or answer.get("test_id")
    except urllib.error.HTTPError as exc:
        state, detail, test_id = "error", f"HTTP {exc.code}: {exc.read()[:200].decode('utf-8', 'replace')}", None
    except Exception as exc:
        state, detail, test_id = "error", type(exc).__name__ + ": " + str(exc)[:200], None
    return _registrar(eid, actor, state, count, detail, test_id)


def _registrar(eid: str, actor: str, state: str, count: int, detail: str, test_id) -> dict:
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


def _en_cola(cfg: dict) -> list[str]:
    """Evaluaciones terminadas que el modo automático (o la marca de envío) debería enviar."""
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
            "ORDER BY created", (cfg.get("updated") or "", cfg["mode"]))]


def auto_pending() -> list[str]:
    """Hasta 5 evaluaciones listas para enviar; las que no tienen rama declarada quedan retenidas."""
    return [eid for eid in _en_cola(config()) if not faltantes_de(eid)][:5]


def retenidos() -> list[dict]:
    """Evaluaciones que el envío automático retiene porque falta la rama declarada."""
    return [{"evaluation_id": eid, "faltantes": miss} for eid in _en_cola(config())
            if (miss := faltantes_de(eid))]


def background(stop) -> None:
    while not stop.is_set():
        try:
            for eid in auto_pending():
                send(eid, "automatico")
        except Exception as exc:
            print("OMEGA DefectDojo:", type(exc).__name__, flush=True)
        stop.wait(60)
