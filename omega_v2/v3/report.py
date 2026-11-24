"""Informe portátil v3 con las vistas originales y evidencia de la evaluación."""
import base64
import hashlib
import json
from io import BytesIO
from pathlib import PurePosixPath
from zipfile import ZipFile
from . import deteccion
from .informe import estructura, practicas
from .. import data, reporting
from .informe import analisis, contrato, datos_sensibles, informe_completo, vistas, web_diagramas
from .informe.endpoints import Endpoint
from .informe.estructura import tapar_titulo
from .informe.modelo import Hallazgo
from .informe.vistas import e, fila, tabla

def digest(value):
    return base64.b64encode(hashlib.sha256(value.encode()).digest()).decode()

STYLE = vistas.ESTILO_BASE + web_diagramas.ESTILO_DG + informe_completo.ESTILO_INFORME
POLICY = ("default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; "
          f"style-src 'sha256-{digest(STYLE)}'; script-src 'sha256-{digest(informe_completo.SCRIPT)}'")

def rows(headers, values):
    return tabla(headers, [fila(*(e(str(cell)) for cell in row)) for row in values], "Sin evidencia disponible.")

def finding(f):
    kind = {"Datos sensibles":"datos", "Secretos": "secreto", "SCA": "sca", "IaC": "iac"}.get(f["capability"], "sast")
    return Hallazgo(kind, f["rule"], tapar_titulo(f["message"], kind, f["rule"]),
                    {"informativa":"info"}.get(f["severity"], f["severity"]), (f["engine"],),
                    f["path"], f.get("line") or 0, f.get("package",""), f.get("installed",""),
                    f.get("fixed",""), f.get("cve",""), f["priority"], bool(f.get("en_kev")),
                    f.get("epss"), bool(f.get("nuevo")))

def render(item):
    inv = item.get("source_inventory") or {}
    hs = [finding(f) for f in item["findings"]]
    eps = [Endpoint(**ep) for ep in inv.get("endpoints", [])]
    layout = {"partes": inv.get("parts", [])} if inv else None
    snippets = {}
    checks = None
    if item.get("source_inventory") is not None:
        with ZipFile(BytesIO(data.input_bytes(item["id"]))) as archive:
            paths = [m.filename for m in archive.infolist() if not m.is_dir() and
                     not deteccion.DIRS_IGNORADOS.intersection(PurePosixPath(m.filename).parts)]
            layout = estructura.leer_estructura(archive, paths, eps)
            snippets = estructura.fragmentos(archive, hs)
            checks = practicas.higiene(archive, paths, deteccion.detectar(paths, {}))
    cards = []
    for h, f in zip(hs, item["findings"]):
        card = analisis.ficha_hallazgo(h, snippets)
        if f.get("remediation"):
            card["arreglo"] = f["remediation"]
        cards.append(card)
    sbom = None
    if "cdxgen" in item["engines"]:
        sbom = json.loads(data.artifact_bytes(item["id"], "cdxgen"))
    flow = json.loads(data.artifact_bytes(item["id"],"bearer")).get("dataflow") if "bearer" in item["engines"] else None
    model = analisis.construir(hs, eps, layout, flow, sbom, snippets)
    model = estructura.retapar_modelo(model, hs, snippets)
    repo = (item.get("context") or {}).get("repository") or item.get("source_name") or item["id"]
    _, contract = contrato.construir(repo, "", eps, hs, (layout or {}).get("campos"))
    sensitive = vistas.cuerpo_datos_sensibles(datos_sensibles.resumir(hs, flow), repo)
    flows = inv.get("destinations", [])
    if flows:
        sensitive += "<h3>Destinos observados en llamadas HTTP</h3>" + rows(
            ["Archivo", "Línea", "Método", "Destino", "Campos"],
            [(x["file"], x["line"], x["method"], x["host"], ", ".join(x["fields"])) for x in flows])
    crypto = "<h3>Claves y certificados</h3>" + rows(["Archivo identificado por extensión"],
                                                      [(p,) for p in inv.get("crypto_files", [])])
    if sbom and any(c.get("type") == "cryptographic-asset" for c in sbom.get("components",[]) if isinstance(c,dict)):
        crypto += vistas.cuerpo_cripto(sbom, ["cbom"], [])
    else:
        crypto += "<h3>Algoritmos</h3><p>Sin inventario de algoritmos en la evidencia de esta corrida.</p>"
    hygiene = "<h3>OpenSSF Scorecard</h3><p>Sin ejecución registrada.</p><h3>Higiene del repo</h3>" + rows(
        ["Archivo", "Control", "Observación"], inv.get("hygiene", []))
    if checks is not None:
        scorecard = json.loads(data.artifact_bytes(item["id"],"scorecard")).get("scorecard") if "scorecard" in item["engines"] else None
        hygiene = vistas.cuerpo_practicas(scorecard, checks, ["practicas"])
    tools = rows(["Motor", "Capacidad", "Estado", "Imagen configurada", "Base configurada"],
                 [(t["label"], ", ".join(t["capabilities"]), t["estado"], t["image"], t["bases"] or "—")
                  for t in item["tools"]])
    sources = rows(["Prioridad", "Criterio"], reporting.PRIORITY_RULES) + rows(["Riesgo", "Criterio"], reporting.RISK_RULES)
    return informe_completo.armar(item, hs, cards, model, sensitive, crypto, hygiene,
                                  vistas.cuerpo_contrato(contract), sources, tools).encode()
