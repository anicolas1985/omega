"""Colector de activos autorizados. El operador configura el activo en su host."""
import argparse
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tempfile
import urllib.request
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

LIMIT = 1024 * 1024
XCCDF = "{http://checklists.nist.gov/xccdf/1.2}"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def collect(config):
    host = config["host"]
    kind = config["kind"]
    if kind == "akamai":
        from akamai.edgegrid import EdgeGridAuth, EdgeRc
        import requests
        profile = config["profile"]
        if not re.fullmatch(r"[1-9][0-9]{0,17}", profile) or not re.fullmatch(r"[a-z0-9-]+\.luna\.akamaiapis\.net", host):
            raise ValueError("ID de configuración o hostname EdgeGrid inválido")
        credentials = Path(config["edgerc"])
        if credentials.stat().st_mode & 0o077:
            raise ValueError("Las credenciales EdgeGrid requieren permisos privados")
        rc = EdgeRc(str(credentials))
        section = config.get("section", "default")
        if rc.get(section, "host") != host:
            raise ValueError("El hostname difiere de la sección EdgeGrid")
        with requests.Session() as session:
            session.auth = EdgeGridAuth.from_edgerc(rc, section)
            response = session.get(f"https://{host}/appsec/v1/configs/{profile}",
                                   timeout=20, allow_redirects=False)
            if response.status_code != 200:
                raise ValueError(f"Akamai respondió HTTP {response.status_code}")
            record = response.json()
            if str(record.get("id")) != profile:
                raise ValueError("Akamai devolvió otra configuración")
            return json.dumps({"host":host,"id":record["id"],
                               "productionVersion":record.get("productionVersion")}).encode()
    if kind == "tls":
        # El inventario también debe observar certificados vencidos o autofirmados.
        # Este contexto sólo recupera el certificado público del endpoint configurado.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, int(config.get("port", 443))), timeout=10) as conn:
            with context.wrap_socket(conn, server_hostname=host) as tls:
                return ssl.DER_cert_to_PEM_cert(tls.getpeercert(binary_form=True)).encode()
    if kind == "podman":
        info = json.loads(subprocess.check_output(["podman","info","--format","json"], timeout=45))
        return json.dumps({"host": {k:info["host"][k] for k in ("hostname","security")}}).encode()
    if kind != "openscap":
        raise ValueError("Motor desconocido")
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "results.xml"
        result = subprocess.run(["oscap","xccdf","eval","--profile",config["profile"],
                                 "--results",str(report),str(Path(config["datastream"]).resolve(strict=True))],
                                stdout=subprocess.DEVNULL, timeout=int(config.get("timeout",1800)))
        if result.returncode not in (0, 2):
            raise RuntimeError("Falló la evaluación OpenSCAP")
        # El datastream puede exceder el tamaño de ingreso. Enviar únicamente el TestResult.
        results = list(ET.parse(report).getroot().iter(XCCDF+"TestResult"))
        if len(results) != 1:
            raise ValueError("Resultado OpenSCAP ambiguo")
        compact = ET.Element(XCCDF+"TestResult")
        for child in results[0]:
            if child.tag in (XCCDF+"target",XCCDF+"profile"):
                compact.append(child)
            elif child.tag == XCCDF+"rule-result":
                rule = ET.SubElement(compact,child.tag,idref=child.attrib["idref"])
                ET.SubElement(rule,XCCDF+"result").text = child.findtext(XCCDF+"result")
        return ET.tostring(compact,encoding="utf-8")


def send(config, payload):
    url = urlsplit(config["argus_url"])
    if (url.scheme != "https" and not (url.scheme == "http" and url.hostname in ("127.0.0.1","::1","localhost"))) or url.username or url.password or url.query or url.fragment:
        raise ValueError("Usá HTTPS o un túnel local para ARGUS")
    if not 0 < len(payload) <= LIMIT:
        raise ValueError("Informe fuera de tamaño")
    target = config["argus_url"].rstrip("/") + "/api/v1/integrations/%d/collect" % int(config["integration_id"])
    key = Path(config["token_file"])
    if key.stat().st_mode & 0o077:
        raise ValueError("El archivo de credencial debe ser privado (0600)")
    req = urllib.request.Request(target, data=payload, headers={"Authorization":"Bearer "+key.read_text().strip()})
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=config.get("ca_file"))))
    with opener.open(req,timeout=30) as response:
        return json.load(response)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config",type=Path)
    config = json.loads(parser.parse_args().config.read_text())
    print(json.dumps(send(config,collect(config))))
