"""Salida para DefectDojo: Generic Findings Import, variables de importación y colección de Postman.

Generic Findings Import rechaza el archivo completo si aparece un campo que no conoce,
por eso cada hallazgo se arma solo con campos admitidos.
"""
from __future__ import annotations

import shlex
from datetime import datetime

from .dedupe import huella
from .modelo import ETIQUETA_TIPO, Hallazgo

SEVERIDAD_DD = {"critica": "Critical", "alta": "High", "media": "Medium", "baja": "Low", "info": "Info"}
ORDEN_DD = ("Info", "Low", "Medium", "High", "Critical")
PISO_POR_PRIORIDAD = {"P0": "Critical", "P1": "High"}
TIPO_PRODUCTO = "SecOps Repos"
TIPO_ESCANEO = "Generic Findings Import"
ESQUEMA_POSTMAN = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"


def severidad_dd(h: Hallazgo, por_prioridad: bool) -> str:
    base = SEVERIDAD_DD[h.severidad]
    piso = PISO_POR_PRIORIDAD.get(h.prioridad) if por_prioridad else None
    if piso and ORDEN_DD.index(piso) > ORDEN_DD.index(base):
        return piso
    return base


def etiquetas(h: Hallazgo) -> list[str]:
    lista = [h.prioridad, h.tipo]
    if h.en_kev:
        lista.append("kev")
    if h.nuevo:
        lista.append("nuevo")
    return lista


def hallazgo_dd(h: Hallazgo, por_prioridad: bool) -> dict:
    if not h.prioridad:
        raise ValueError(f"hallazgo sin priorizar: {h.regla}")
    descripcion = "\n".join(filter(None, [
        h.titulo,
        "",
        f"Tipo: {ETIQUETA_TIPO[h.tipo]}",
        f"Prioridad: {h.prioridad}" + (" (KEV de CISA)" if h.en_kev else ""),
        f"Severidad informada por la herramienta: {SEVERIDAD_DD[h.severidad]}",
        f"Herramientas: {', '.join(h.herramientas)}",
        f"Paquete: {h.paquete}@{h.version}" if h.paquete else "",
    ]))
    datos: dict[str, object] = {
        "title": f"{h.regla} — {h.titulo}"[:500],
        "severity": severidad_dd(h, por_prioridad),
        "description": descripcion,
        "unique_id_from_tool": huella(h),
        "vuln_id_from_tool": h.regla[:500],
        "static_finding": True,
        "dynamic_finding": False,
        "tags": etiquetas(h),
        "known_exploited": h.en_kev,
    }
    if h.archivo:
        datos["file_path"] = h.archivo[:4000]
    if h.linea:
        datos["line"] = h.linea
    if h.cve:
        datos["cve"] = h.cve[:50]
    if h.paquete:
        datos["component_name"] = h.paquete[:500]
        datos["component_version"] = h.version[:100]
    if h.version_corregida:
        datos["fix_available"] = True
        datos["fix_version"] = h.version_corregida[:100]
        datos["mitigation"] = f"Actualizar {h.paquete or 'el componente'} a {h.version_corregida} o superior."
    if h.epss is not None:
        datos["epss_score"] = round(h.epss, 5)
    return datos


def documento_dd(hallazgos: list[Hallazgo], por_prioridad: bool) -> dict:
    return {"findings": [hallazgo_dd(h, por_prioridad) for h in hallazgos]}


def engagement_por_defecto(momento: datetime) -> str:
    return f"SecOps-{momento:%Y-%m}"


def variables_importacion(producto: str, repo: str, commit: str, rama: str, cerrar_anteriores: bool,
                          momento: datetime) -> str:
    """Archivo que enviar_defectdojo.sh carga con `source`: todo valor que viene de datos va con shlex.quote."""
    lineas = [
        f": \"${{DD_TIPO_PRODUCTO:={TIPO_PRODUCTO}}}\"",
        f": \"${{DD_ENGAGEMENT:={engagement_por_defecto(momento)}}}\"",
        f"DD_PRODUCTO={shlex.quote(producto)}",
        f"DD_TEST_TITULO={shlex.quote(repo)}",
        f"DD_COMMIT={shlex.quote(commit)}",
        f"DD_RAMA={shlex.quote(rama)}",
        f"DD_CERRAR_ANTERIORES={'true' if cerrar_anteriores else 'false'}",
        f"DD_TIPO_ESCANEO={shlex.quote(TIPO_ESCANEO)}",
        "DD_ARCHIVO=hallazgos_dd.json",
    ]
    return "\n".join(lineas) + "\n"


def _formulario(cerrar: bool) -> list[dict]:
    campos = [
        ("scan_type", TIPO_ESCANEO), ("product_type_name", "{{tipo_producto}}"), ("product_name", "{{producto}}"),
        ("engagement_name", "{{engagement}}"), ("test_title", "{{test_titulo}}"), ("auto_create_context", "true"),
        ("deduplication_on_engagement", "true"), ("minimum_severity", "Info"), ("active", "true"),
        ("verified", "false"), ("commit_hash", "{{commit}}"), ("branch_tag", "{{rama}}"),
    ]
    if cerrar:
        campos.append(("close_old_findings", "{{cerrar_anteriores}}"))
    return [{"key": "file", "type": "file", "src": "hallazgos_dd.json"}] + [
        {"key": k, "value": v, "type": "text"} for k, v in campos]


def _pedido(nombre: str, metodo: str, ruta: str, cuerpo: dict | None = None) -> dict:
    pedido: dict = {"method": metodo, "header": [], "url": "{{dd_url}}" + ruta}
    if cuerpo:
        pedido["body"] = cuerpo
    return {"name": nombre, "request": pedido}


def coleccion_postman(repo: str) -> dict:
    return {
        "info": {"name": f"DefectDojo - {repo}", "schema": ESQUEMA_POSTMAN},
        "auth": {"type": "apikey", "apikey": [
            {"key": "key", "value": "Authorization", "type": "string"},
            {"key": "value", "value": "Token {{dd_token}}", "type": "string"},
            {"key": "in", "value": "header", "type": "string"},
        ]},
        "item": [
            _pedido("1 - Probar conexión y token", "GET", "/api/v2/user_profile/"),
            _pedido("2 - Importar hallazgos", "POST", "/api/v2/reimport-scan/", {"mode": "formdata", "formdata": _formulario(True)}),
            _pedido("3 - Ver lo importado", "GET", "/api/v2/findings/?product_name={{producto}}&active=true&limit=100"),
            _pedido("4 - Explotadas (KEV) abiertas", "GET", "/api/v2/findings/?product_name={{producto}}&tags=kev&active=true&limit=100"),
            _pedido("Opcional - Crear tipo de producto", "POST", "/api/v2/product_types/",
                    {"mode": "raw", "raw": '{"name": "{{tipo_producto}}"}', "options": {"raw": {"language": "json"}}}),
            _pedido("Opcional - Importar como test nuevo", "POST", "/api/v2/import-scan/", {"mode": "formdata", "formdata": _formulario(False)}),
        ],
    }


def entorno_postman(producto: str, repo: str, commit: str, rama: str, cerrar_anteriores: bool, momento: datetime) -> dict:
    valores = {
        "dd_url": "", "producto": producto, "tipo_producto": TIPO_PRODUCTO, "engagement": engagement_por_defecto(momento),
        "test_titulo": repo, "commit": commit, "rama": rama, "cerrar_anteriores": "true" if cerrar_anteriores else "false",
    }
    return {
        "name": f"DefectDojo - {repo}",
        "values": [{"key": k, "value": v, "type": "default", "enabled": True} for k, v in valores.items()]
        + [{"key": "dd_token", "value": "", "type": "secret", "enabled": True}],
        "_postman_variable_scope": "environment",
    }
