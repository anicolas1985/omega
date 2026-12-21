"""Informe portátil v3 con las vistas originales y evidencia de la evaluación."""
import base64
import hashlib
import json
from copy import deepcopy
import re
from dataclasses import replace
from pathlib import PurePosixPath
from . import deteccion
from .informe import estructura, practicas
from .. import data, reporting
from .informe import analisis, contrato, datos_sensibles, informe_completo, vistas, web_diagramas
from .informe.endpoints import Endpoint
from .informe.estructura import tapar_titulo
from .informe.modelo import Hallazgo, SEVERIDADES
from .informe.vistas import e, fila, tabla

def digest(value):
    return base64.b64encode(hashlib.sha256(value.encode()).digest()).decode()

STYLE = vistas.ESTILO_BASE + web_diagramas.ESTILO_DG + informe_completo.ESTILO_INFORME
POLICY = ("default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; "
          f"style-src 'sha256-{digest(STYLE)}'; script-src 'sha256-{digest(informe_completo.SCRIPT)}'")

# El id de la página le da a cada regla más peso que los estilos generales de la web (#omega p, #omega th…).
AMBITO = "#omega .omega-diagramas"
# Los colores del tema oscuro solo aplican con data-theme="dark"; el claro usa los del informe.
OSCURO = ':root[data-theme="dark"] ' + AMBITO
BASE_NEUTRA = AMBITO + " *{color:inherit;background-color:transparent;border-color:#E3E6EB;letter-spacing:normal}"


def _acotar(selectores: str) -> str:
    salida = []
    for s in selectores.split(","):
        s = s.strip()
        if s in ("body", "html", ":root"):
            salida.append(AMBITO)
        elif s.startswith(("body ", "body>")):
            salida.append(AMBITO + s[4:])
        else:
            salida.append(AMBITO + " " + s)
    return ",".join(salida)


def _acotar_css(css: str) -> str:
    """Prefija cada regla con el contenedor de la web; deja afuera @page y las reglas de impresión."""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    salida, i = [], 0
    while i < len(css):
        abre = css.find("{", i)
        if abre < 0:
            break
        cabeza = css[i:abre].strip()
        if cabeza.startswith("@"):
            nivel, j = 1, abre + 1
            while nivel and j < len(css):
                nivel += {"{": 1, "}": -1}.get(css[j], 0)
                j += 1
            if cabeza.startswith("@media") and "print" not in cabeza:
                salida.append(cabeza + "{" + _acotar_css(css[abre + 1:j - 1]) + "}")
            i = j
            continue
        cierra = css.find("}", abre)
        if cabeza:
            salida.append(_acotar(cabeza) + "{" + css[abre + 1:cierra] + "}")
        i = cierra + 1
    return "\n".join(salida)


DARK_OVERRIDE = f"""
{AMBITO} {{background:transparent;color:var(--fg)}}
{AMBITO} .tarjeta,{AMBITO} .vista,{AMBITO} .lienzo,{AMBITO} .hz,{AMBITO} .ep,{AMBITO} .nodo,{AMBITO} .bloque,{AMBITO} .chip,{AMBITO} .req .r {{background:var(--surface);border-color:var(--stroke);color:var(--fg)}}
{OSCURO} .vista.activo,{OSCURO} .leer,{OSCURO} .fila-dato.sel td {{background:#22284a;border-color:var(--accent);color:var(--fg)}}
{OSCURO} .vista span,{OSCURO} .nota,{OSCURO} .sub,{OSCURO} .bajada-seccion,{OSCURO} .etapa-nombre,{OSCURO} .tipo,{OSCURO} .origen-ep,{OSCURO} th {{color:var(--muted)}}
{OSCURO} .fila-dato:hover td,{OSCURO} .nodo:hover {{background:#182438}}
{OSCURO} .cu-ok {{background:var(--surface);border-color:var(--stroke)}}
{OSCURO} .s-nose,{OSCURO} .etiqueta {{background:#1f2c42;color:var(--fg)}}
{OSCURO} .e-P0,{OSCURO} .e-critico,{OSCURO} .s-mal {{background:#471d24;color:#ff9aa6}}
{OSCURO} .e-P1,{OSCURO} .e-alto {{background:#472c18;color:#ffba75}}
{OSCURO} .e-P2,{OSCURO} .e-medio,{OSCURO} .s-aviso {{background:#423716;color:#f1d361}}
{OSCURO} .e-bajo,{OSCURO} .e-ok,{OSCURO} .s-ok {{background:#14382c;color:#72e0b4}}
{OSCURO} .e-info {{background:#1b2c4d;color:#8cc0ff}}
"""

DIAGRAMAS_CSS = BASE_NEUTRA + "\n" + _acotar_css(STYLE) + "\n" + DARK_OVERRIDE


def rows(headers, values):
    return tabla(headers, [fila(*(e(str(cell)) for cell in row)) for row in values], "Sin evidencia disponible.")

def finding(f):
    kind = {"Datos sensibles":"datos", "Secretos": "secreto", "SCA": "sca", "IaC": "iac"}.get(f["capability"], "sast")
    return Hallazgo(kind, f["rule"], tapar_titulo(f["message"], kind, f["rule"]),
                    {"informativa":"info"}.get(f["severity"], f["severity"]), tuple(f.get("motores") or [f["engine"]]),
                    f["path"], f.get("line") or 0, f.get("package",""), f.get("installed",""),
                    f.get("fixed",""), f.get("cve",""), f["priority"], bool(f.get("en_kev")),
                    f.get("epss"), bool(f.get("nuevo")))

def unir_sca(hallazgos, crudos):
    """Une los hallazgos de dependencias que varias herramientas reportan sobre el mismo paquete, versión y archivo.

    Solo une SCA con paquete conocido. Devuelve los hallazgos unidos y, en paralelo, la lista de hallazgos crudos que
    forma cada uno. Los crudos no se modifican. Los demás tipos pasan sin cambios.
    """
    grupos, orden = {}, []
    for i, h in enumerate(hallazgos):
        clave = (h.cve or h.regla, h.paquete, h.version, h.archivo) if h.tipo == "sca" and h.paquete else ("solo", i)
        if clave not in grupos:
            grupos[clave] = []
            orden.append(clave)
        grupos[clave].append(i)
    unidos, miembros = [], []
    for clave in orden:
        idx = grupos[clave]
        base = hallazgos[idx[0]]
        if len(idx) > 1:
            grupo = [hallazgos[i] for i in idx]
            herramientas = tuple(dict.fromkeys(t for h in grupo for t in h.herramientas))
            epss = [h.epss for h in grupo if h.epss is not None]
            base = replace(
                base, herramientas=herramientas,
                severidad=min((h.severidad for h in grupo), key=SEVERIDADES.index),
                prioridad=min((h.prioridad for h in grupo if h.prioridad), default=""),
                version_corregida=next((h.version_corregida for h in grupo if h.version_corregida), ""),
                cve=next((h.cve for h in grupo if h.cve), ""),
                en_kev=any(h.en_kev for h in grupo), epss=max(epss) if epss else None,
                nuevo=any(h.nuevo for h in grupo))
        unidos.append(base)
        miembros.append([crudos[i] for i in idx])
    return unidos, miembros


def preparar(item, *, solo_observaciones=False):
    """Hallazgos, fichas y modelo de diagramas de una evaluación; base del informe y de la pantalla Arquitectura."""
    inv = item.get("source_inventory") or {}
    registros = [f for f in item["findings"] if not solo_observaciones or not _evento_ejecucion(f)]
    hs, miembros = unir_sca([finding(f) for f in registros], registros)
    eps = [Endpoint(**ep) for ep in inv.get("endpoints", [])]
    layout = {"partes": inv.get("parts", []), "campos": inv.get("fields", [])} if inv else None
    snippets = {}
    checks = None
    if item.get("source_inventory") is not None:
        try:
            with data.open_input(item["id"]) as archive:
                paths = [m.filename for m in archive.infolist() if not m.is_dir() and
                         not deteccion.DIRS_IGNORADOS.intersection(PurePosixPath(m.filename).parts)]
                layout = estructura.leer_estructura(archive, paths, eps)
                snippets = estructura.fragmentos(archive, hs)
                checks = practicas.higiene(archive, paths, deteccion.detectar(paths, {}))
        except (OSError, ValueError):
            # El archivo ya se borró: se usan los fragmentos guardados en el informe.
            snippets = item.get("fragmentos") or {}
    cards = []
    for h, grupo in zip(hs, miembros):
        card = analisis.ficha_hallazgo(h, snippets)
        remediacion = next((f["remediation"] for f in grupo if f.get("remediation")), "")
        if remediacion:
            card["arreglo"] = remediacion
        cards.append(card)
    sbom = None
    if "cdxgen" in item["engines"]:
        sbom = json.loads(data.artifact_bytes(item["id"], "cdxgen"))
    flow = json.loads(data.artifact_bytes(item["id"],"bearer")).get("dataflow") if "bearer" in item["engines"] else None
    model = analisis.construir(hs, eps, layout, flow, sbom, snippets)
    model = estructura.retapar_modelo(model, hs, snippets)
    repo = (item.get("context") or {}).get("repository") or item.get("source_name") or item["id"]
    return {"inv": inv, "hs": hs, "eps": eps, "layout": layout, "checks": checks, "cards": cards,
            "sbom": sbom, "flow": flow, "model": model, "repo": repo}


def diagramas(item):
    """Fragmento HTML con las cuatro vistas, para insertar en la web (sin documento ni script)."""
    base = preparar(item)
    return informe_completo.armar_diagramas(base["model"], base["repo"])

def openapi_evaluacion(item):
    """Contrato recuperable con la misma evidencia que usa el informe técnico."""
    if item.get("openapi_document") is not None:
        doc = item["openapi_document"]
        if (doc.get("info") or {}).get("x-omega-inventario-datos") == 1:
            return doc
        return contrato.mostrar_datos(deepcopy(doc), (item.get("source_inventory") or {}).get("fields", []))
    if item.get("source_inventory") is None:
        raise ValueError("No hay inventario de código disponible para generar OpenAPI")
    base = preparar(item)
    document, _ = contrato.construir(base["repo"], "", base["eps"], base["hs"],
                                     (base["layout"] or {}).get("campos"))
    return document


def _evento_ejecucion(hallazgo):
    return hallazgo.get("rule") == "control-no-ejecutado" and hallazgo.get("capability") == "Control no ejecutado"


def render(item):
    base = preparar(item, solo_observaciones=True)
    inv, hs, eps, layout, checks = base["inv"], base["hs"], base["eps"], base["layout"], base["checks"]
    cards, sbom, flow, model, repo = base["cards"], base["sbom"], base["flow"], base["model"], base["repo"]
    doc, contract = contrato.construir(repo, "", eps, hs, (layout or {}).get("campos"))
    contract["version"] = doc["openapi"]
    sensitive = vistas.cuerpo_datos_sensibles(datos_sensibles.resumir(hs, flow), repo, compacto=True)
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
    sources = rows(["Prioridad (P0–P4)", "Criterio"], reporting.PRIORITY_RULES) + rows(["Riesgo", "Criterio"], reporting.RISK_RULES)
    from .. import validaciones_dinamicas
    from ..curls import evaluacion as curls_evaluacion
    validaciones = validaciones_dinamicas.listar(item["id"])
    return informe_completo.armar(item, hs, cards, model, sensitive, crypto, hygiene,
                                  vistas.cuerpo_contrato(contract), sources, tools,
                                  validaciones=validaciones, alcance_contrato=contract, curls=curls_evaluacion.capturas(item["id"]),
                                  eventos=[{"engine": f["engine"], "message": tapar_titulo(f["message"], "sast", f["rule"])}
                                           for f in item["findings"] if _evento_ejecucion(f)]).encode()
