"""Integraciones de evidencia de host. El servidor nunca se conecta al host."""
import hashlib
import hmac
import secrets
import json
from datetime import datetime, timezone
import subprocess
import ssl
import re
import xml.etree.ElementTree as ET

HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
PROFILE = re.compile(r"[A-Za-z0-9_.-]{1,200}")
KINDS = ("podman", "openscap", "tls", "akamai")

def valid_profile(kind, profile):
    if not isinstance(profile, str):
        return False
    if kind == "openscap":
        return bool(PROFILE.fullmatch(profile))
    if kind == "akamai":
        return bool(re.fullmatch(r"[1-9][0-9]{0,17}", profile))
    return profile == ""



def schema(con):
    con.execute("""CREATE TABLE IF NOT EXISTS host_integrations (
        id INTEGER PRIMARY KEY, kind TEXT NOT NULL, host TEXT NOT NULL,
        profile TEXT NOT NULL, imported_at TEXT, digest TEXT,
        UNIQUE(kind,host,profile))""")

    con.execute("""CREATE TABLE IF NOT EXISTS collector_keys (
        integration INTEGER PRIMARY KEY REFERENCES host_integrations(id),
        digest TEXT NOT NULL, last_seen TEXT, last_report TEXT)""")


def rotate_key(con, iid):
    if not con.execute("SELECT 1 FROM host_integrations WHERE id=?", (iid,)).fetchone():
        raise ValueError("Integración inexistente")
    token = secrets.token_urlsafe(32)
    con.execute("""INSERT INTO collector_keys(integration,digest) VALUES(?,?)
        ON CONFLICT(integration) DO UPDATE SET digest=excluded.digest""",
        (iid,hashlib.sha256(token.encode()).hexdigest()))
    return token


def check_key(con, iid, header):
    row = con.execute("SELECT digest FROM collector_keys WHERE integration=?", (iid,)).fetchone()
    return bool(row and header.startswith("Bearer ") and
                hmac.compare_digest(row[0],hashlib.sha256(header[7:].encode()).hexdigest()))


def configure(con, data):
    if not isinstance(data, dict) or set(data) - {"kind", "host", "profile"}:
        raise ValueError("Configuración inválida")
    kind, host, profile = (data.get(k, "") for k in ("kind", "host", "profile"))
    if kind not in KINDS or not isinstance(host, str) or not HOST.fullmatch(host):
        raise ValueError("Ingresá el hostname en minúsculas")
    if not valid_profile(kind, profile):
        raise ValueError("Perfil incompatible con el conector")
    con.execute("INSERT OR IGNORE INTO host_integrations(kind,host,profile) VALUES(?,?,?)", (kind,host,profile))
    return con.execute("SELECT id FROM host_integrations WHERE kind=? AND host=? AND profile=?", (kind,host,profile)).fetchone()[0]


def podman(data, host):
    try:
        info = json.loads(data)["host"]
        if info["hostname"].lower() != host:
            raise ValueError("El hostname del informe difiere del configurado")
        flags = info["security"]
        if not isinstance(flags, dict):
            raise ValueError("Falta host.security")
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("Informe Podman inválido") from exc
    for key in ("rootless", "seccompEnabled", "selinuxEnabled"):
        value = flags.get(key)
        yield key, str(value), ("not_evaluated" if type(value) is not bool else "ok" if value else "deviation")


def openscap(data, host, profile):
    if b"<!" in data or b"\x00" in data:
        raise ValueError("XML no admitido")
    try:
        root = ET.fromstring(data.decode("utf-8-sig"))
    except ET.ParseError as exc:
        raise ValueError("XML inválido") from exc
    prefix = "{http://checklists.nist.gov/xccdf/1.2}"
    reports = list(root.iter(prefix + "TestResult"))
    if len(reports) != 1:
        raise ValueError("Se requiere un TestResult XCCDF 1.2")
    report = reports[0]
    target = report.findtext(prefix + "target", "")
    selected = report.find(prefix + "profile")
    if target.strip().lower() != host or selected is None or selected.get("idref") != profile:
        raise ValueError("Host o perfil distintos de la configuración")
    for rule in report.findall(prefix + "rule-result"):
        outcome = rule.findtext(prefix + "result", "")
        name = rule.get("idref", "")
        if not PROFILE.fullmatch(name):
            raise ValueError("Identificador de regla inválido")
        yield name, outcome, {"pass":"ok", "fail":"deviation", "error":"error"}.get(outcome,"not_evaluated")


def certificate(data, host, collected=False):
    try:
        text = data.decode("ascii").strip()
        if not re.fullmatch(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----", text):
            raise ValueError("Se requiere un único certificado público PEM")
        der = ssl.PEM_cert_to_DER_cert(text)
        result = subprocess.run(["openssl","x509","-inform","DER","-noout","-dates","-checkhost",host],
                                input=der, capture_output=True, timeout=5, check=True)
        lines = result.stdout.decode("ascii").splitlines()
        matches = "Hostname " + host + " does match certificate" in lines
        if not collected and not matches:
            raise ValueError("El certificado no corresponde al host configurado")
        dates = dict(line.split("=",1) for line in lines if line.startswith(("notBefore=","notAfter=")))
        instant = datetime.now(timezone.utc).timestamp()
        valid = ssl.cert_time_to_seconds(dates["notBefore"]) <= instant <= ssl.cert_time_to_seconds(dates["notAfter"])
    except (KeyError, subprocess.SubprocessError) as exc:
        raise ValueError("Certificado X.509 inválido") from exc
    if collected:
        yield "x509.hostname", host if matches else "Nombre diferente", "ok" if matches else "deviation"
    yield "x509.validity", dates["notBefore"] + " / " + dates["notAfter"], "ok" if valid else "deviation"


def ingest(con, iid, data, at, collected=False):
    row = con.execute("SELECT * FROM host_integrations WHERE id=?", (iid,)).fetchone()
    if row is None:
        raise ValueError("Configuración inexistente")
    kind, host = row["kind"], row["host"]
    digest = hashlib.sha256(data).hexdigest()
    # TLS validity changes over time even when the PEM bytes are identical.
    if row["digest"] == digest and not collected:
        return {"sha256": digest, "duplicate": True}
    if kind == "tls":
        items = list(certificate(data,host,collected))
    elif kind == "akamai":
        report = json.loads(data)
        if not isinstance(report, dict) or report.get("host") != host or str(report.get("id")) != row["profile"]:
            raise ValueError("La configuración de Akamai difiere del activo")
        version = report.get("productionVersion")
        if version is not None and (type(version) != int or version < 1):
            raise ValueError("Versión de producción inválida")
        items = [("akamai.production." + row["profile"], str(version) if version else "Sin versión activa",
                  "ok" if version else "deviation")]
    elif kind == "podman":
        items = list(podman(data,host))
    else:
        items = list(openscap(data,host,row["profile"]))
    if not 0 < len(items) <= 5000:
        raise ValueError("Cantidad de controles inválida")
    for name, observed, status in items:
        expected = {"podman":"True", "openscap":"pass", "tls":"Vigente al observar","akamai":"Versión activa en producción"}[kind]
        if name == "x509.hostname":
            expected = host
        con.execute("""INSERT INTO controls(asset,control,expected,observed,status,evidence,source,observed_at,kind,control_id)
            VALUES(?,?,?,?,?,?,?,?,?,?)""", (host,name,expected,observed,status,"sha256:"+digest,kind,at,"collected" if collected else "imported",name))
    con.execute("UPDATE host_integrations SET imported_at=?,digest=? WHERE id=?", (at,digest,iid))
    return {"controls": len(items), "sha256": digest}
