"""Inteligencia de amenazas online para priorizar: KEV (CISA) y EPSS (FIRST).

La consulta la hace solo el Core, nunca los motores. La salida está limitada por Cilium a
www.cisa.gov y api.first.org. Todo se guarda con su fecha; si no hay red, la priorización
sigue con lo último guardado y el informe dice desde cuándo es el dato.
"""
from __future__ import annotations

import json
import re
import threading
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from . import data, destinos
from .errores import EntradaInvalida

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
UMBRAL_EPSS = 0.10
TTL = timedelta(hours=24)
_lock = threading.Lock()


def initialize() -> None:
    with data.connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated TEXT NOT NULL,
          updated_by TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS kev(cve TEXT PRIMARY KEY, added TEXT NOT NULL, name TEXT NOT NULL,
          ransomware INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS epss(cve TEXT PRIMARY KEY, score REAL NOT NULL, percentile REAL NOT NULL,
          date TEXT NOT NULL, fetched TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS intel_status(source TEXT PRIMARY KEY, fetched TEXT, ok INTEGER NOT NULL,
          detail TEXT NOT NULL DEFAULT '', items INTEGER NOT NULL DEFAULT 0);
        """)


def enabled() -> bool:
    with data.connect() as con:
        row = con.execute("SELECT value FROM settings WHERE key='inteligencia_online'").fetchone()
    return row is None or row["value"] == "1"


def set_enabled(actor: str, value: bool) -> None:
    from . import auth
    with data.connect() as con:
        con.execute("INSERT INTO settings VALUES('inteligencia_online',?,?,?) ON CONFLICT(key) DO UPDATE "
                    "SET value=excluded.value,updated=excluded.updated,updated_by=excluded.updated_by",
                    ("1" if value else "0", data.now(), actor))
    auth.audit(actor, "ajustes.inteligencia", "kev-epss", "activada" if value else "desactivada")


def status() -> dict:
    with data.connect() as con:
        rows = {r["source"]: dict(r) for r in con.execute("SELECT * FROM intel_status")}
    return {"enabled": enabled(), "kev": rows.get("kev"), "epss": rows.get("epss"),
            "umbral_epss": UMBRAL_EPSS, "fuentes": {"kev": KEV_URL, "epss": EPSS_URL}}


def _record(source: str, ok: bool, detail: str, items: int = 0) -> None:
    with data.connect() as con:
        if ok:
            con.execute("INSERT OR REPLACE INTO intel_status VALUES(?,?,1,?,?)", (source, data.now(), detail[:200], items))
        else:
            con.execute("INSERT INTO intel_status(source,fetched,ok,detail,items) VALUES(?,NULL,0,?,0) "
                        "ON CONFLICT(source) DO UPDATE SET ok=0,detail=excluded.detail", (source, detail[:200]))


def _get(url: str, limit: int) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "omega-secops/2", "Accept": "application/json"})
    with destinos.opener().open(req, timeout=20) as resp:
        body = resp.read(limit + 1)
    if len(body) > limit:
        raise EntradaInvalida("respuesta demasiado grande")
    return body


def _stale(source: str) -> bool:
    with data.connect() as con:
        row = con.execute("SELECT fetched,ok FROM intel_status WHERE source=?", (source,)).fetchone()
    if not row or not row["fetched"]:
        return True
    return datetime.fromisoformat(row["fetched"]) < datetime.now(timezone.utc) - TTL


def refresh_kev(force: bool = False, fetch=_get) -> None:
    if not force and not _stale("kev"):
        return
    try:
        feed = json.loads(fetch(KEV_URL, 30 * 1024 * 1024))
        # knownRansomwareCampaignUse: «Known» si CISA la vio en campañas de ransomware, «Unknown» si no.
        items = [(v["cveID"], str(v.get("dateAdded", "")), str(v.get("vulnerabilityName", ""))[:200],
                  int(str(v.get("knownRansomwareCampaignUse", "")).strip().lower() == "known"))
                 for v in feed.get("vulnerabilities", []) if CVE.fullmatch(str(v.get("cveID", "")))]
        if len(items) < 100:
            raise EntradaInvalida("catálogo KEV inesperadamente corto")
        with data.connect() as con:
            con.execute("BEGIN IMMEDIATE")
            con.execute("DELETE FROM kev")
            con.executemany("INSERT OR REPLACE INTO kev(cve,added,name,ransomware) VALUES(?,?,?,?)", items)
            con.execute("COMMIT")
        _record("kev", True, "catálogo " + str(feed.get("catalogVersion", "")), len(items))
    except Exception as exc:
        _record("kev", False, type(exc).__name__ + ": " + str(exc)[:150])


def refresh_epss(cves: list[str], fetch=_get) -> None:
    """Consulta EPSS solo para CVE sin dato vigente, de a 100."""
    limit = (datetime.now(timezone.utc) - TTL).isoformat()
    with data.connect() as con:
        fresh = {r["cve"] for r in con.execute("SELECT cve FROM epss WHERE fetched>=?", (limit,))}
    pending = sorted({c for c in cves if CVE.fullmatch(c)} - fresh)
    fetched = 0
    try:
        for i in range(0, len(pending), 100):
            batch = pending[i:i + 100]
            body = json.loads(fetch(EPSS_URL + "?" + urllib.parse.urlencode({"cve": ",".join(batch)}), 2 * 1024 * 1024))
            rows = [(d["cve"], float(d["epss"]), float(d["percentile"]), str(d.get("date", "")), data.now())
                    for d in body.get("data", []) if CVE.fullmatch(str(d.get("cve", "")))]
            with data.connect() as con:
                con.executemany("INSERT OR REPLACE INTO epss VALUES(?,?,?,?,?)", rows)
            fetched += len(rows)
        if pending:
            _record("epss", True, f"{fetched} puntajes de {len(pending)} CVE consultados", fetched)
    except Exception as exc:
        _record("epss", False, type(exc).__name__ + ": " + str(exc)[:150])


def detalle(cves: set[str]) -> dict[str, dict]:
    """Inteligencia de explotación por CVE: alta en KEV (fecha), uso en ransomware y EPSS (puntaje y percentil)."""
    if not cves:
        return {}
    marks, args = ",".join("?" * len(cves)), tuple(cves)
    result: dict[str, dict] = {}
    with data.connect() as con:
        for r in con.execute(f"SELECT cve,added,ransomware FROM kev WHERE cve IN ({marks})", args):
            result.setdefault(r["cve"], {}).update(kev=True, kev_fecha=r["added"] or None, ransomware=bool(r["ransomware"]))
        for r in con.execute(f"SELECT cve,score,percentile FROM epss WHERE cve IN ({marks})", args):
            result.setdefault(r["cve"], {}).update(epss=r["score"], epss_percentil=r["percentile"])
    return result


def lookup(cves: set[str]) -> tuple[set[str], dict[str, float]]:
    info = detalle(cves)
    return ({c for c, d in info.items() if d.get("kev")},
            {c: d["epss"] for c, d in info.items() if d.get("epss") is not None})


def cves_recientes() -> list[str]:
    from . import analisis
    found: set[str] = set()
    for item in data.list_evaluations()[:30]:
        analysis = analisis.analyze(item["id"], enrich=False)
        found |= {f["cve"] for f in (analysis or {}).get("findings", []) if f.get("cve")}
    return sorted(found)


def refresh_all(force: bool = False) -> dict:
    with _lock:
        if not enabled():
            return status()
        refresh_kev(force)
        refresh_epss(cves_recientes())
        return status()


def background(stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            refresh_all()
        except Exception as exc:
            print("OMEGA inteligencia:", type(exc).__name__, flush=True)
        stop.wait(900)
