"""Contrato OpenAPI de un repo, para identificar los endpoints a verificar con DAST.

Se arma con lo que Omega ya extrae (escaner/endpoints.py):
  - si el repo trae su propia especificación OpenAPI/Swagger, sus rutas son la base ("documentadas");
  - las rutas que aparecen en el código y no en la especificación se agregan marcadas como sin documentar;
  - si no hay especificación, el contrato sale entero del código y queda marcado como inferido.

Los datos declarados y los inferidos se inventarían por separado; la inferencia no sustituye al contrato declarado.
La dirección del servidor queda como variable para configurarla por ambiente.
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


def inventariar_datos(documento: dict, campos: list[dict]) -> dict:
    """Datos por operación, sin ejemplos ni valores. Solo resuelve referencias locales."""
    from .analisis import categoria_campo

    def mapa(valor):
        return valor if isinstance(valor, dict) else {}

    def resolver(nodo, vistos):
        while isinstance(nodo, dict) and "$ref" in nodo:
            ref = nodo["$ref"]
            if not isinstance(ref, str) or not ref.startswith("#/") or ref in vistos or len(vistos) >= 24:
                return {}, vistos
            vistos = vistos | {ref}
            nodo = documento
            for parte in ref[2:].split("/"):
                nodo = nodo.get(parte.replace("~1", "/").replace("~0", "~")) if isinstance(nodo, dict) else None
        return (nodo if isinstance(nodo, dict) else {}), vistos

    def propiedades(nodo, presupuesto, prefijo="", vistos=frozenset(), profundidad=0):
        if profundidad >= 12 or presupuesto[0] <= 0:
            return
        presupuesto[0] -= 1
        nodo, vistos = resolver(nodo, vistos)
        for nombre, campo in mapa(nodo.get("properties")).items():
            if presupuesto[0] <= 0:
                return
            ruta = f"{prefijo}.{nombre}" if prefijo else nombre
            esquema, _ = resolver(campo, vistos)
            yield ruta, esquema.get("type"), categoria_campo(nombre)
            yield from propiedades(campo, presupuesto, ruta, vistos, profundidad + 1)
        if nodo.get("items"):
            yield from propiedades(nodo["items"], presupuesto, prefijo + "[]" if prefijo else "", vistos, profundidad + 1)
        for clave in ("allOf", "anyOf", "oneOf"):
            variantes = nodo.get(clave)
            for variante in variantes if isinstance(variantes, list) else []:
                if presupuesto[0] <= 0:
                    return
                yield from propiedades(variante, presupuesto, prefijo, vistos, profundidad + 1)

    por_lugar = {f'{c["archivo"]}:{c["linea"]}': c for c in campos}
    inventario = {}
    for ruta, operaciones in documento.get("paths", {}).items():
        for metodo, op in operaciones.items():
            if metodo.lower() not in METODOS_OPENAPI:
                continue
            datos = {}
            presupuesto = [1000]

            def agregar(origen, ubicacion, nombre, tipo, categoria):
                clave = origen, ubicacion, nombre
                datos[clave] = {"origen": origen, "ubicacion": ubicacion, "campo": nombre,
                               "tipo": tipo or "no determinado", "clasificacion": categoria or "sin clasificar"}

            def contenido(nodo, ubicacion):
                nodo, vistos = resolver(nodo, frozenset())
                for media in mapa(nodo.get("content")).values():
                    for nombre, tipo, categoria in propiedades(mapa(media).get("schema"), presupuesto, vistos=vistos):
                        agregar("declarado", ubicacion, nombre, tipo, categoria)

            if op.get("x-omega-documentado"):
                for p in op.get("parameters") or []:
                    p, vistos = resolver(p, frozenset())
                    if p.get("name"):
                        esquema, _ = resolver(p.get("schema"), vistos)
                        agregar("declarado", p.get("in", "parametro"), p["name"],
                                esquema.get("type"), categoria_campo(p["name"]))
                contenido(op.get("requestBody"), "entrada")
                for codigo, respuesta in mapa(op.get("responses")).items():
                    contenido(respuesta, f"salida {codigo}")

            for fuente in op.get("x-omega-archivos", []):
                c = por_lugar.get(fuente)
                if not c:
                    continue
                entra = c.get("entra") or {}
                for ubicacion, items in (("path", entra.get("ruta")), ("query", entra.get("consulta")),
                                         ("header", entra.get("encabezados")),
                                         ("entrada", (entra.get("cuerpo") or {}).get("campos")),
                                         ("salida", (c.get("sale") or {}).get("campos"))):
                    for campo in items or []:
                        nombre = campo["nombre"]
                        agregar("inferido", ubicacion, nombre, campo.get("tipo"), categoria_campo(nombre))

            declarados = {("salida" if u.startswith("salida ") else u, n) for o, u, n in datos if o == "declarado"}
            inferidos = {(u, n) for o, u, n in datos if o == "inferido"}
            # Una diferencia de nombres es evidencia para revisar, no un incumplimiento confirmado.
            diferencias = [{"ubicacion": u, "campo": n} for u, n in sorted(inferidos - declarados)]
            evidencia = {"estado": "con evidencia" if datos else "sin evidencia de campos",
                         "autenticacion": ("declarada" if "security" in op else "no determinada"),
                         "respuestas_declaradas": list(mapa(op.get("responses"))) if op.get("x-omega-documentado") else [],
                         "campos": list(datos.values())}
            if presupuesto[0] <= 0:
                evidencia["inventario_limitado"] = True
            if op.get("x-omega-documentado"):
                evidencia["inferidos_no_declarados"] = diferencias
            inventario[(ruta, metodo)] = evidencia
    return inventario


def mostrar_datos(documento: dict, campos: list[dict]) -> dict:
    """Agrega metadatos de solo lectura, sin alterar schemas ni seguridad del contrato."""
    for (ruta, metodo), ficha in inventariar_datos(documento, campos).items():
        documento["paths"][ruta][metodo]["x-omega-datos"] = ficha
    documento["info"]["x-omega-inventario-datos"] = 1
    return documento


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

    mostrar_datos(documento, campos or [])
    filas = sorted(operaciones.values(), key=lambda o: (-o["hallazgos"], not o["sin_documentar"], o["ruta"], o["metodo"]))
    resumen = {
        "origen": origen, "especificaciones": especificaciones, "total": len(operaciones),
        "sin_documentar": sum(1 for o in operaciones.values() if o["sin_documentar"]),
        "con_hallazgos": sum(1 for o in operaciones.values() if o["hallazgos"]),
        "frameworks": sorted({f for o in operaciones.values() for f in o["frameworks"]}),
        "endpoints": filas,
    }
    return documento, resumen
