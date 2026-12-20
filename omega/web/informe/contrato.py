"""Contrato OpenAPI de un repo, para identificar los endpoints a verificar con DAST.

Se arma con lo que Omega ya extrae (escaner/endpoints.py):
  - si el repo trae su propia especificación OpenAPI/Swagger, sus rutas son la base ("documentadas");
  - las rutas que aparecen en el código y no en la especificación se agregan marcadas como sin documentar;
  - si no hay especificación, el contrato sale entero del código y queda marcado como inferido.

Lo inferido del código tiene rutas, métodos y parámetros de ruta; no tiene el formato de los cuerpos, los
tipos ni la autenticación. La dirección del servidor queda como variable para configurarla por ambiente.
Se escribe en OpenAPI 3.0.3, el formato que mejor importan ZAP y la mayoría de las herramientas DAST.
"""
from __future__ import annotations

import re
from copy import deepcopy
from collections import Counter

from .endpoints import Endpoint
from .modelo import Hallazgo

PARAMETRO = re.compile(r"\{([^}/]+)\}|:([A-Za-z_]\w*)|<(?:[^:>]+:)?([A-Za-z_]\w*)>")
ORIGEN_ESPECIFICACION = "OpenAPI"
METODOS_OPENAPI = ("get", "post", "put", "patch", "delete", "options", "head")


def normalizar_ruta(ruta: str) -> str:
    """/clientes/:id, /clientes/<int:id> y /clientes/{id} quedan como /clientes/{id}."""
    texto = PARAMETRO.sub(lambda m: "{" + next(g for g in m.groups() if g) + "}", ruta.strip())
    texto = re.sub(r"/{2,}", "/", "/" + texto.lstrip("/"))
    return texto.rstrip("/") or "/"


def parametros(ruta: str) -> list[str]:
    return re.findall(r"\{([^}/]+)\}", ruta)


TIPO_OPENAPI = {"int": "integer", "integer": "integer", "long": "integer", "short": "integer", "byte": "integer",
                "double": "number", "float": "number", "bigdecimal": "number", "number": "number",
                "boolean": "boolean", "bool": "boolean"}


def _esquema_tipo(tipo: str) -> dict:
    base = (tipo or "").split("<")[0].split("[")[0].split(".")[-1].strip().lower()
    esquema = {"type": TIPO_OPENAPI.get(base, "string")}
    if base in ("localdate", "date"):
        esquema["format"] = "date"
    elif base in ("localdatetime", "instant", "datetime"):
        esquema["format"] = "date-time"
    return esquema


def _esquema_objeto(objeto: dict) -> dict:
    """Esquema JSON de un cuerpo leído del código; los campos sensibles llevan x-omega-dato."""
    from .analisis import categoria_campo
    if not objeto.get("campos"):
        return {"type": "object", "x-omega-campos-desconocidos": True} if not objeto.get("conocido") else _esquema_tipo(objeto.get("tipo", ""))
    propiedades = {}
    for c in objeto["campos"]:
        esquema = _esquema_tipo(c.get("tipo", ""))
        categoria = categoria_campo(c["nombre"])
        if categoria:
            esquema["x-omega-dato"] = categoria
        propiedades[c["nombre"]] = esquema
    esquema = {"type": "object", "properties": propiedades}
    if objeto.get("tipo"):
        esquema["title"] = objeto["tipo"].rstrip("[]")
    if objeto.get("tipo", "").endswith("[]"):
        return {"type": "array", "items": esquema}
    return esquema


def _aplicar_campos(operacion: dict, campos: dict) -> None:
    entra, sale = campos.get("entra") or {}, campos.get("sale") or {}
    params = operacion.setdefault("parameters", [])
    nombres = {p["name"] for p in params}
    for lugar, clave in (("query", "consulta"), ("header", "encabezados")):
        for c in entra.get(clave, []):
            if c["nombre"] not in nombres:
                params.append({"name": c["nombre"], "in": lugar, "required": False, "schema": _esquema_tipo(c.get("tipo", ""))})
    for p in params:
        tipo = next((c.get("tipo") for c in entra.get("ruta", []) if c["nombre"] == p["name"] and p["in"] == "path"), None)
        if tipo:
            p["schema"] = _esquema_tipo(tipo)
    if not params:
        operacion.pop("parameters")
    if entra.get("cuerpo"):
        operacion["requestBody"] = {"required": True, "content": {"application/json": {"schema": _esquema_objeto(entra["cuerpo"])}}}
    if sale.get("pagina"):
        operacion["responses"] = {"200": {"description": "Página HTML", "content": {"text/html": {}}}}
    elif sale.get("vacio"):
        operacion["responses"] = {"204": {"description": "Sin cuerpo"}}
    elif sale.get("conocido") or sale.get("campos"):
        operacion["responses"] = {"200": {"description": "Respuesta leída del código",
                                          "content": {"application/json": {"schema": _esquema_objeto(sale)}}}}
    operacion["x-omega-campos-leidos"] = True


def construir(repo: str, commit: str, endpoints: list[Endpoint], hallazgos: list[Hallazgo],
              campos: list[dict] | None = None) -> tuple[dict, dict]:
    """Devuelve (documento OpenAPI, resumen para la web). `campos`: datos de entrada y salida leídos del código."""
    campos_por_lugar = {f'{c["archivo"]}:{c["linea"]}': c for c in campos or []}
    especificaciones = sorted({e.archivo for e in endpoints if e.origen == ORIGEN_ESPECIFICACION})
    hallazgos_por_archivo = Counter(h.archivo for h in hallazgos if h.archivo)
    operaciones: dict[tuple[str, str], dict] = {}
    for endpoint in endpoints:
        ruta = normalizar_ruta(endpoint.ruta)
        incierto = endpoint.metodo not in {m.upper() for m in METODOS_OPENAPI}
        metodo = "get" if incierto else endpoint.metodo.lower()
        op = operaciones.setdefault((ruta, metodo), {"ruta": ruta, "metodo": metodo.upper(), "documentado": False,
                                                    "en_codigo": False, "archivos": [], "frameworks": set(),
                                                    "metodo_incierto": False})
        if endpoint.origen == ORIGEN_ESPECIFICACION:
            op["documentado"] = True
        else:
            op["en_codigo"] = True
            op["frameworks"].add(endpoint.origen)
            op["metodo_incierto"] = op["metodo_incierto"] or incierto
        lugar = f"{endpoint.archivo}:{endpoint.linea}" if endpoint.linea else endpoint.archivo
        if lugar not in op["archivos"]:
            op["archivos"].append(lugar)
    for op in operaciones.values():
        archivos_codigo = {a.rsplit(":", 1)[0] for a in op["archivos"]} - set(especificaciones)
        op["hallazgos"] = sum(hallazgos_por_archivo[a] for a in archivos_codigo)
        op["sin_documentar"] = bool(especificaciones) and op["en_codigo"] and not op["documentado"]
        op["frameworks"] = sorted(op["frameworks"])

    origen = "especificacion-del-repo-y-codigo" if especificaciones else "inferido-del-codigo"
    documento = {
        "openapi": "3.0.3",
        "info": {
            "title": repo, "version": commit[:12] or "sin-commit",
            "description": ("Contrato generado por Omega para pruebas DAST. "
                            + ("Base: la especificación del repo, más rutas del código que no están documentadas."
                               if especificaciones else
                               "Inferido del código: rutas, métodos, parámetros y, cuando se pudieron leer, los campos "
                               "de entrada y salida. Autenticación no determinada.")),
            "x-omega-origen": origen, "x-omega-especificaciones": especificaciones,
        },
        "servers": [{"url": "{protocolo}://{servidor}",
                     "description": "Completar con el ambiente a probar (desarrollo, QA, etc.)",
                     "variables": {"protocolo": {"default": "https", "enum": ["https", "http"]},
                                   "servidor": {"default": "localhost"}}}],
        "paths": {},
    }
    usados: set[str] = set()
    for (ruta, metodo), op in sorted(operaciones.items()):
        base = re.sub(r"[^A-Za-z0-9]+", "_", f"{metodo}_{ruta}").strip("_") or metodo
        identificador, n = base, 2
        while identificador in usados:
            identificador, n = f"{base}_{n}", n + 1
        usados.add(identificador)
        operacion = {
            "operationId": identificador, "summary": f"{metodo.upper()} {ruta}",
            "responses": {"default": {"description": "Respuesta no documentada"}},
            "x-omega-autenticacion": "no-determinada",
            "x-omega-documentado": op["documentado"], "x-omega-en-codigo": op["en_codigo"],
            "x-omega-archivos": op["archivos"], "x-omega-hallazgos": op["hallazgos"],
        }
        if op["metodo_incierto"]:
            operacion["x-omega-metodo-incierto"] = True
        nombres = parametros(ruta)
        if nombres:
            operacion["parameters"] = [{"name": p, "in": "path", "required": True, "schema": {"type": "string"}}
                                       for p in nombres]
        if not op["documentado"]:
            leidos = next((campos_por_lugar[a] for a in op["archivos"] if a in campos_por_lugar), None)
            if leidos:
                _aplicar_campos(operacion, leidos)
        documento["paths"].setdefault(ruta, {})[metodo] = operacion

    declared_version = None
    for endpoint in endpoints:
        if not endpoint.declaracion:
            continue
        version = endpoint.declaracion.get("version", "3.0.3")
        if declared_version and declared_version != version:
            raise ValueError("Especificaciones OpenAPI con versiones incompatibles")
        declared_version = documento["openapi"] = version
        operation = documento["paths"][normalizar_ruta(endpoint.ruta)][endpoint.metodo.lower()]
        declared = deepcopy(endpoint.declaracion["operation"])
        # Preserve the declared response, authentication and payload schemas.
        operation.update(declared)
        operation["x-omega-autenticacion"] = "declarada" if "security" in declared else "no-determinada"
        for category, entries in endpoint.declaracion["components"].items():
            target = documento.setdefault("components", {}).setdefault(category, {})
            for name, value in entries.items():
                if name in target and target[name] != value:
                    raise ValueError("Especificaciones OpenAPI con componentes incompatibles")
                target[name] = deepcopy(value)

    filas = sorted(operaciones.values(), key=lambda o: (-o["hallazgos"], not o["sin_documentar"], o["ruta"], o["metodo"]))
    resumen = {
        "origen": origen, "especificaciones": especificaciones, "total": len(operaciones),
        "sin_documentar": sum(1 for o in operaciones.values() if o["sin_documentar"]),
        "con_hallazgos": sum(1 for o in operaciones.values() if o["hallazgos"]),
        "frameworks": sorted({f for o in operaciones.values() for f in o["frameworks"]}),
        "endpoints": filas,
    }
    return documento, resumen
