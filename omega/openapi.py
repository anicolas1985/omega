"""Especificación OpenAPI 3.0.3 de la API del Core, generada desde la tabla `RUTAS` de api.py.

Sale de la misma tabla que usa el despacho, así que no puede quedar desactualizada respecto de las rutas
ni de su control de acceso. Documenta rutas, métodos, parámetros, permiso y roles de cada una, y cómo se
autentica cada pedido. Los campos de los cuerpos y de las respuestas salen de esquemas_api.py: cada ruta
migrada los publica en `components.schemas` y los referencia con `$ref`, y cada propiedad lleva
`x-omega-datos` con la clase de dato que maneja. Las rutas exentas (redirecciones y descargas binarias) llevan la respuesta genérica.
Solo incluye la API (`/api/`, `/internal/` y `/salud`), no los archivos de la interfaz.

Como programa (`python3 -m omega.openapi`) genera lo que se versiona:
    todo            regenera los tres archivos generados (especificación, inventario de la API y de la base)
    especificacion  escribe docs/api/openapi.json
    inventario      escribe docs/seguridad/inventario-datos-api.md (qué datos entran y salen de cada endpoint)
Sin argumentos imprime la especificación. El inventario de la base SQLite sale de omega/inventario_bd.py. tests/test_inventario_datos_api.py falla si lo versionado se desvía.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys
from functools import lru_cache

from . import analisis, auth, config, data, esquemas_api

TITULO = "OMEGA · API del Core"

# Descripción y esquema de cada parámetro de consulta que declara la tabla. Si un mismo nombre significa
# cosas distintas según la ruta, la tabla lo declara como «nombre=clave» y la clave elige la entrada.
CONSULTA = {
    "format": ("Formato del informe.", {"type": "string", "enum": ["html", "json", "pdf", "v3"], "default": "html"}),
    "download": ("Con «1», descarga el informe JSON (format=json) o HTML técnico (format=v3).", {"type": "string", "enum": ["1"]}),
    "days": ("Período del panel, en días.", {"type": "string", "enum": ["7", "30", "90"], "default": "30"}),
    "scope": ("Alcance: producto, componente o colección.", {"type": "string"}),
    "fail_on": ("Severidad mínima que viola el gate OPA.", {"type": "string", "enum": ["critica", "alta", "media", "baja"], "default": "alta"}),
    "source_type": ("Solo alias compatibles con este source_type (git*, curl).", {"type": "string"}),
    "product": ("Producto del catálogo (identificador) para ver solo sus controles aplicables.", {"type": "string"}),
    "producto_hallazgo": ("Solo hallazgos de este producto (nombre exacto).", {"type": "string"}),
    "repo": ("Solo hallazgos de este repositorio (nombre exacto).", {"type": "string"}),
    "severity": ("Solo hallazgos de esta severidad.", {"type": "string", "enum": list(analisis.SEV_ORDER)}),
    "priority": ("Solo hallazgos de esta prioridad (" + ", ".join(analisis.PRIORITIES) + ").", {"type": "string"}),
    "engine": ("Solo hallazgos de este motor, incluidos los correlacionados.",
               {"type": "string", "enum": sorted(data.MOTORS)}),
    "kev": ("Con «1», solo hallazgos con CVE en el catálogo KEV.", {"type": "string", "enum": ["1"]}),
    "group": ("Con «1», agrupa los hallazgos correlacionados entre motores.", {"type": "string", "enum": ["1"]}),
    "repository": ("Repositorio del catálogo.", {"type": "string", "pattern": "^cat-[a-f0-9]{20}$"}),
    "evaluation": ("Evaluación de referencia.", {"type": "string", "pattern": "^ev-[a-f0-9]{20}$"}),
    "q": ("Texto a buscar.", {"type": "string", "maxLength": 180}),
    "run": ("Evaluación donde buscar.", {"type": "string"}),
    "finding": ("Hallazgo puntual.", {"type": "string"}),
    "motor_regla": ("Solo reglas de este motor (semgrep u opengrep).", {"type": "string", "enum": ["semgrep", "opengrep"]}),
    "lenguaje": ("Solo reglas de este lenguaje.", {"type": "string"}),
    "owasp": ("Solo reglas de esta categoría OWASP (A03:2021, LLM01:2025).", {"type": "string"}),
    "estado_regla": ("Solo reglas con este estado efectivo (bloqueante, informativa, deshabilitada o heredada).",
                     {"type": "string", "enum": ["bloqueante", "informativa", "deshabilitada", "heredada"]}),
    "limit": ("Reglas por página (máximo 200).", {"type": "integer", "minimum": 1, "maximum": 200}),
    "offset": ("Desplazamiento de la página de resultados.", {"type": "integer", "minimum": 0}),
    "current": ("Con «1», solo la evaluación vigente de cada repositorio.", {"type": "string", "enum": ["1"]}),
    "from": ("Desde esta fecha (ISO 8601).", {"type": "string"}),
    "to": ("Hasta esta fecha (ISO 8601).", {"type": "string"}),
    "production": ("Con «1», solo ramas productivas.", {"type": "string", "enum": ["1"]}),
    "ids": ("Evaluaciones elegidas (con scope=selected); el parámetro se repite una vez por evaluación.",
            {"type": "array", "items": {"type": "string", "pattern": "^ev-[a-f0-9]{20}$"}}),
    "state": ("Estado devuelto por Entra ID.", {"type": "string"}),
    "code": ("Código de autorización devuelto por Entra ID.", {"type": "string"}),
    "error": ("Error devuelto por Entra ID.", {"type": "string"}),
}

ESQUEMAS_DE_SEGURIDAD = {
    "sesion": {"type": "apiKey", "in": "cookie", "name": auth.COOKIE,
               "description": "Sesión iniciada con POST /api/session o con Entra ID. Con OMEGA_COOKIE_SECURE=1 "
                              "(perfil production) se llama «" + auth.COOKIE_SEGURA + "»."},
    "csrf": {"type": "apiKey", "in": "header", "name": "X-OMEGA-CSRF",
             "description": "Valor «1». Obligatoria en todo POST, salvo el resultado interno de un motor."},
    "ci": {"type": "http", "scheme": "bearer",
           "description": "Token de CI del repositorio, emitido en Ajustes. Solo ve las evaluaciones de su repositorio."},
    "interno": {"type": "http", "scheme": "bearer",
                "description": "Credencial de la evaluación, solo para los Jobs de transferencia de OMEGA."},
}

ERROR = {"$ref": "#/components/responses/Error"}


def roles_con(permiso: str) -> list[str]:
    return [rol for rol in auth.ROLES if permiso in auth.permissions(rol)]


def _grupos(patron: str) -> list[tuple[int, int, str]]:
    """Grupos de captura del primer nivel: (inicio, fin, contenido)."""
    grupos, profundidad, inicio, i = [], 0, 0, 0
    while i < len(patron):
        c = patron[i]
        if c == "\\":
            i += 2
            continue
        if c == "(":
            if profundidad == 0:
                inicio = i
            profundidad += 1
        elif c == ")":
            profundidad -= 1
            if profundidad == 0:
                grupos.append((inicio, i + 1, patron[inicio + 1:i]))
        i += 1
    return grupos


def _literal(texto: str) -> str:
    return re.sub(r"\\(.)", r"\1", texto)


def _parametro(contenido: str) -> tuple[str, dict]:
    if contenido.startswith("ev-"):
        return "evaluacion", {"type": "string", "pattern": "^" + contenido + "$"}
    if contenido.startswith("cat-"):
        return "repositorio", {"type": "string", "pattern": "^" + contenido + "$"}
    if contenido.startswith("inf-"):
        return "version", {"type": "string", "pattern": "^" + contenido + "$"}
    if contenido.startswith("cu-"):
        return "prueba", {"type": "string", "pattern": "^" + contenido + "$"}
    if contenido.startswith("[a-z0-9][a-z0-9._-]"):
        return "alias", {"type": "string", "pattern": "^" + contenido + "$"}
    if contenido.startswith("[a-z][a-z0-9._-]"):
        return "usuario", {"type": "string", "pattern": "^" + contenido + "$"}
    if contenido == "[a-z0-9-]+":
        return "control", {"type": "string", "pattern": "^[a-z0-9-]+$"}
    opciones = [_literal(o) for o in contenido.split("|")]
    if set(opciones) <= set(data.MOTORS):
        return "motor", {"type": "string", "enum": opciones}
    if set(opciones) == {"ejecutivo", "tecnico", "remediacion"}:
        return "informe", {"type": "string", "enum": opciones}
    if set(opciones) == {"html", "pdf"}:
        return "formato", {"type": "string", "enum": opciones}
    if set(opciones) == {"submit", "review", "publish"}:
        return "accion", {"type": "string", "enum": opciones}
    if set(opciones) == {"architecture", "diagrams"}:
        return "vista", {"type": "string", "enum": opciones}
    return "valor", {"type": "string", "enum": opciones}


def plantilla(patron) -> tuple[str, list[dict]]:
    """Ruta en formato OpenAPI («/api/evaluations/{evaluacion}») y sus parámetros de ruta."""
    if isinstance(patron, str):
        return patron, []
    texto = patron.pattern.removeprefix("^").removesuffix("$")
    salida, parametros, ultimo = [], [], 0
    for inicio, fin, contenido in _grupos(texto):
        salida.append(_literal(texto[ultimo:inicio]))
        if "|" not in contenido and re.fullmatch(r"[a-z]+", contenido):
            salida.append(contenido)  # Grupo de una sola opción: es parte fija de la ruta.
        else:
            nombre, esquema = _parametro(contenido)
            salida.append("{" + nombre + "}")
            parametros.append({"name": nombre, "in": "path", "required": True, "schema": esquema})
        ultimo = fin
    salida.append(_literal(texto[ultimo:]))
    return "".join(salida), parametros


def es_de_la_api(plantilla_ruta: str) -> bool:
    return plantilla_ruta.startswith(("/api/", "/internal/")) or plantilla_ruta == "/salud"


def etiqueta(ruta: str) -> str:
    if ruta.startswith("/internal/"):
        return "Interno (Jobs de OMEGA)"
    if ruta.startswith(("/api/session", "/api/oidc", "/api/settings/sso")):
        return "Sesión y SSO"
    if ruta.startswith(("/api/users", "/api/v3/users", "/api/audit", "/api/openapi")):
        return "Usuarios y auditoría"
    if "/defectdojo" in ruta or ruta.startswith(("/api/settings", "/api/v3/git-providers")):
        return "Ajustes, DefectDojo e inteligencia"
    if ruta.endswith(("/gate", "/opa")) or ruta.startswith(("/api/v3/pipeline", "/api/opa")):
        return "Pipeline"
    if ruta.startswith(("/api/catalog", "/api/architectures", "/api/v3/repositories", "/api/v3/production-branch")):
        return "Catálogo y arquitectura"
    if ruta.startswith(("/api/v3/schedule", "/api/v3/repeat")):
        return "Programaciones"
    if ruta.startswith(("/api/v3/inspect", "/api/v3/revise", "/api/v3/variant", "/api/v3/profiles",
                        "/api/v3/launch", "/api/v3/controls")):
        return "Plan de análisis y controles"
    if ruta.startswith("/api/evaluations"):
        return "Evaluaciones e informes"
    return "Estado y pantallas"


def _acceso(ruta, api) -> tuple[list[dict], str]:
    """Requisitos de seguridad y descripción del acceso de una ruta."""
    post = ruta.metodo in ("POST", "PATCH")
    if ruta.acceso == api.PUBLICO:
        return ([{"csrf": []}] if post else []), "Pública." + (" Exige la cabecera CSRF." if post else "")
    if ruta.acceso == api.INTERNO:
        return [{"interno": []}], "Interna: solo los Jobs de OMEGA, con la credencial de la evaluación."
    if ruta.acceso == api.CI_O_LEER:
        roles = ", ".join(roles_con("leer"))
        return ([{"ci": []}, {"sesion": []}],
                f"Token de CI del repositorio, o sesión con el permiso «leer» (roles: {roles}).")
    roles = roles_con(ruta.acceso)
    texto = f"Sesión con el permiso «{ruta.acceso}» (roles: {', '.join(roles)})."
    if "lector" in roles:
        texto += (" Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados;"
                  " los listados y vistas agregadas le responden 403.")
    if post:
        texto += " Exige la cabecera CSRF."
    return [{"sesion": [], "csrf": []} if post else {"sesion": []}], texto


def _componente(componentes: dict, nombre: str, esquema: dict) -> dict:
    componentes[nombre] = esquema
    return {"$ref": "#/components/schemas/" + nombre}


# Rutas con cuerpo que no es JSON (el ZIP o el resultado crudo de un motor): se describen en `_cuerpo`.
CUERPOS_BINARIOS = ("/api/v3/inspect", "/internal/result/{evaluacion}/{motor}")


def _cuerpo(ruta_api: str, declarado: dict | None = None) -> dict:
    if declarado is not None:
        return {"required": True, "content": {"application/json": {"schema": declarado}}}
    if ruta_api == "/api/v3/inspect":
        binario = {"schema": {"type": "string", "format": "binary"}}
        return {"required": True, "content": {"application/zip": binario, "application/gzip": binario}}
    if ruta_api.startswith("/internal/result/"):
        return {"required": True, "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}
    return {"required": True,
            "content": {"application/json": {"schema": {"type": "object"}}}}


def _operacion(ruta, api, componentes: dict) -> tuple[str, dict]:
    camino, parametros = plantilla(ruta.patron)
    seguridad, acceso = _acceso(ruta, api)
    for declarado in ruta.consulta:
        nombre, _, clave = declarado.partition("=")
        descripcion, esquema = CONSULTA[clave or nombre]
        parametro = {"name": nombre, "in": "query", "required": False, "description": descripcion, "schema": esquema}
        if esquema["type"] == "array":
            parametro.update(style="form", explode=True)  # ?ids=a&ids=b
        parametros.append(parametro)
    respuestas = {"2XX": {"description": "Respuesta correcta."}, "400": ERROR, "500": ERROR}
    if ruta.acceso != api.PUBLICO or ruta.metodo in ("POST", "PATCH"):
        respuestas["403"] = ERROR
    if ruta.acceso not in (api.PUBLICO, api.INTERNO):
        respuestas["401"] = ERROR
    if parametros and any(p["in"] == "path" for p in parametros):
        respuestas["404"] = ERROR
    operacion_id = ruta.metodo.lower() + re.sub(r"[^A-Za-z0-9]+", "_", camino).rstrip("_")
    esquemas = esquemas_api.esquema_de(ruta.metodo, camino)
    if esquemas:
        for codigo, esquema in esquemas["salida"].items():
            ref = _componente(componentes, esquemas_api.nombre_componente(operacion_id, "Salida" + codigo), esquema)
            contenido = {"application/json": {"schema": ref}}
            if codigo.startswith("2"):
                respuestas.pop("2XX", None)
                respuestas[codigo] = {"description": "Respuesta correcta.", "content": contenido}
            else:
                respuestas[codigo] = {"description": "Error con su motivo.", "content": contenido}
        for nombre, clase in esquemas["entrada"]["consulta"].items():
            for parametro in parametros:
                if parametro["name"] == nombre and parametro["in"] == "query":
                    parametro["schema"] = {**parametro["schema"], esquemas_api.CLAVE: clase}
    for nombre, clase in esquemas_api.CONSULTA_EXENTAS.get((ruta.metodo, camino), {}).items():
        for parametro in parametros:
            if parametro["name"] == nombre and parametro["in"] == "query":
                parametro["schema"] = {**parametro["schema"], esquemas_api.CLAVE: clase}
    operacion = {
        "operationId": operacion_id,
        "summary": ruta.resumen,
        "description": "Acceso: " + acceso,
        "tags": [etiqueta(camino)],
        "security": seguridad,
        "responses": dict(sorted(respuestas.items())),
        "x-omega-acceso": ruta.acceso,
    }
    if parametros:
        operacion["parameters"] = parametros
    if ruta.metodo in ("POST", "PATCH"):
        declarado = esquemas["entrada"]["cuerpo"] if esquemas else None
        if declarado is not None:
            declarado = _componente(componentes, esquemas_api.nombre_componente(operacion_id, "Entrada"), declarado)
        if esquemas and declarado is None and camino not in CUERPOS_BINARIOS:
            pass  # Migrada y sin cuerpo: no hay requestBody.
        else:
            operacion["requestBody"] = _cuerpo(camino, declarado)
    return camino, operacion


@lru_cache(maxsize=1)
def especificacion() -> dict:
    from . import api
    caminos: dict[str, dict] = {}
    componentes: dict[str, dict] = {"Error": esquemas_api.ERROR}
    for ruta in api.RUTAS:
        camino, _ = plantilla(ruta.patron)
        if not es_de_la_api(camino):
            continue
        camino, operacion = _operacion(ruta, api, componentes)
        caminos.setdefault(camino, {})[ruta.metodo.lower()] = operacion
    etiquetas = sorted({op["tags"][0] for metodos in caminos.values() for op in metodos.values()})
    return {
        "openapi": "3.0.3",
        "info": {
            "title": TITULO,
            "version": config.RELEASE,
            "description": (
                "API del Core de OMEGA, generada desde la tabla de rutas del código: cada operación indica su "
                "permiso y los roles que lo tienen. El Core es de uso interno y no se publica en Internet. "
                "Los campos de los cuerpos y de las respuestas se van detallando por ruta, cada uno con la clase "
                "de dato que maneja (`x-omega-datos`); los errores responden siempre `{\"error\": \"mensaje\"}`, y un error interno incluye una referencia que también "
                "queda en el log."),
        },
        # Con OMEGA_PREFIJO (overlay que comparte host) la base es esa ruta: «/» en el host compartido es otro Core.
        "servers": [{"url": config.PREFIJO + "/", "description": "El mismo Core que sirve esta especificación."}],
        "tags": [{"name": nombre} for nombre in etiquetas],
        "paths": dict(sorted(caminos.items())),
        "components": {
            "securitySchemes": ESQUEMAS_DE_SEGURIDAD,
            "schemas": dict(sorted(componentes.items())),
            "responses": {"Error": {"description": "Error con su motivo.", "content": {
                "application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}},
        },
    }


# --------------------------------------------------------------------------- inventario de datos

RAIZ = pathlib.Path(__file__).resolve().parent.parent
ARCHIVO_ESPECIFICACION = RAIZ / "docs" / "api" / "openapi.json"
ARCHIVO_INVENTARIO = RAIZ / "docs" / "seguridad" / "inventario-datos-api.md"
COMANDO_ESPECIFICACION = "python3 -m omega.openapi especificacion"
COMANDO_INVENTARIO = "python3 -m omega.openapi inventario"
SIN_CLASIFICAR = "sin clasificar"
PROFUNDIDAD_MAXIMA = 12

# Particularidades de los esquemas ya conocidas: el esquema las modela como opcionales o nulables, sin
# cambiar los handlers. Se listan acá (y no se leen de las notas de trabajo) para que el inventario sea reproducible.
INCONSISTENCIAS = (
    "`GET /api/settings/sso` y `POST`: `enabled` es entero 0/1 (`GET /api/oidc/status` lo devuelve booleano); `updated` y `updated_by` solo existen si alguien guardó la configuración.",
    "`GET /api/evaluations/{id}/normalized` e informes: `context` es null sin repositorio del catálogo; `dast_motor` es null o un objeto según haya DAST.",
    "`GET /api/evaluations/{id}/reports/{informe}?format=json`: los informes ejecutivo y de remediación no traen `findings` (sí el técnico y `/normalized`); `summary`, `fragmentos`, `source_inventory` y `actions` dependen del tipo.",
    "Hallazgos normalizados: campos distintos por motor (`cve`, `package` y `fixed` solo en SCA; `framework` solo en checkov; `remediation` a veces ausente), `line` null en SCA, `epss` y `kev_fecha` null sin inteligencia. El esquema declara los conocidos y admite propiedades extra.",
    "Evaluaciones: `repository_id`, `repository`, `component` y `product` son null en evaluaciones sin repositorio del catálogo.",
    "`POST /api/v3/repeat`: responde 200 con la política `missing` y 201 con `branch` o `snapshot` (misma acción, distinto código).",
    "`POST /api/v3/schedule-pause` responde `{\"paused\": true}`; `schedule-resume` y `schedule-delete` responden `{\"ok\": true}` (claves distintas para acciones hermanas).",
    "`GET /api/architectures/{id}`: en la revisión 0, `sha256` y `created` son null y falta `resumen`.",
    "`GET /api/v3/repositories/{id}/diagrams` responde HTML (no JSON) con 200; solo `architecture` responde JSON. `cambios_detectados` y `rama_productiva` pueden ser null.",
    "Programaciones: el `payload` suma `profile_id`, `selection`, `pinned_variants`, `commands` e `images` solo con perfil o controles fijados.",
    "`GET`/`POST /api/settings/defectdojo`: `updated` y `updated_by` solo existen tras guardar; `verify_tls` es entero 1 en la salida y booleano en la entrada.",
    "`GET /api/settings/inteligencia`: `kev` y `epss` son null hasta el primer intento de actualización.",
    "`POST /api/evaluations/{id}/dast`: el cuerpo admite `actor` y `origen`, pero el servidor los ignora. `GET` devuelve `actor` null si los trajo el motor.",
    "`GET /api/v3/variants`: `options` es una lista heterogénea `[parámetro, valores]` (string y array).",
    "`GET /api/v3/controls`: `recipes[motor].details` expone la especificación del Job (imagen, uid/gid, cuenta de servicio, namespace, montajes): datos de configuración de la instalación para cualquier rol con permiso «leer».",
)

ORDEN_METODOS = ("get", "post", "patch")


def serializar(spec: dict) -> str:
    return json.dumps(spec, ensure_ascii=False, indent=2) + "\n"


def _resolver(esquema, spec: dict) -> dict:
    if not isinstance(esquema, dict):
        return {}  # `true`: cualquier valor, sin clasificar.
    ref = esquema.get("$ref")
    if not ref:
        return esquema
    nodo = spec
    for parte in ref.removeprefix("#/").split("/"):
        nodo = nodo[parte]
    return nodo


def _tipo(esquema: dict) -> str:
    tipo = esquema.get("type", "cualquiera")
    return tipo + "?" if esquema.get("nullable") else tipo


def campos(esquema: dict, spec: dict, nombre: str = "", obligatorio: bool = True, nivel: int = 0) -> list[tuple]:
    """Aplana un esquema en filas (campo, tipo, clasificación, obligatorio); una por propiedad hoja."""
    esquema = _resolver(esquema, spec)
    nombre_raiz = nombre or "(cuerpo)"
    if nivel >= PROFUNDIDAD_MAXIMA:
        return [(nombre_raiz, _tipo(esquema), esquema.get(esquemas_api.CLAVE, SIN_CLASIFICAR), obligatorio)]
    if esquema.get("type") == "array":
        return campos(esquema.get("items", {}), spec, nombre_raiz + "[]", obligatorio, nivel + 1)
    propiedades = esquema.get("properties")
    if propiedades:
        requeridas = set(esquema.get("required", ()))
        filas = []
        for clave, hija in propiedades.items():
            ruta = f"{nombre}.{clave}" if nombre else clave
            filas += campos(hija, spec, ruta, clave in requeridas, nivel + 1)
        return filas
    adicional = esquema.get("additionalProperties")
    if isinstance(adicional, dict):
        return campos(adicional, spec, nombre_raiz + ".*", False, nivel + 1)
    return [(nombre_raiz, _tipo(esquema), esquema.get(esquemas_api.CLAVE, SIN_CLASIFICAR), obligatorio)]


def filas_de_operacion(operacion: dict, spec: dict) -> list[tuple]:
    """Filas (dirección, campo, tipo, clasificación, obligatorio) de lo que entra y lo que sale."""
    filas = []
    cuerpo = operacion.get("requestBody", {}).get("content", {}).get("application/json")
    if cuerpo:
        filas += [("entrada (cuerpo)", *f) for f in campos(cuerpo["schema"], spec)]
    for parametro in operacion.get("parameters", ()):
        if parametro["in"] == "query":
            esquema = _resolver(parametro["schema"], spec)
            filas.append(("entrada (consulta)", parametro["name"], _tipo(esquema),
                          esquema.get(esquemas_api.CLAVE, SIN_CLASIFICAR), bool(parametro.get("required"))))
    for codigo, respuesta in sorted(operacion["responses"].items()):
        esquema = respuesta.get("content", {}).get("application/json", {}).get("schema")
        if esquema is None or esquema == ERROR:
            continue
        if esquema.get("$ref") == "#/components/schemas/Error":
            continue
        filas += [(f"salida {codigo}", *f) for f in campos(esquema, spec)]
    return filas


def _celda(texto) -> str:
    return str(texto).replace("|", "\\|").replace("\n", " ")


def inventario(spec: dict | None = None) -> str:
    spec = spec or especificacion()
    operaciones = []
    for camino, metodos in spec["paths"].items():
        for metodo in sorted(metodos, key=lambda m: ORDEN_METODOS.index(m) if m in ORDEN_METODOS else 99):
            operaciones.append((metodo.upper(), camino, metodos[metodo]))
    total_filas, por_clase, donde = 0, {}, {}
    secciones = []
    for metodo, camino, operacion in operaciones:
        filas = filas_de_operacion(operacion, spec)
        total_filas += len(filas)
        for direccion, campo, _, clase, _ in filas:
            por_clase[clase] = por_clase.get(clase, 0) + 1
            donde.setdefault(clase, {}).setdefault((metodo, camino), set()).add(direccion.split(" ")[0])
        acceso = operacion["description"].removeprefix("Acceso: ")
        bloque = [f"### `{metodo} {camino}`", "", operacion["summary"] + ".", "", f"Acceso: {acceso}", ""]
        if filas:
            bloque += ["| Dirección | Campo | Tipo | Clasificación | Obligatorio |", "|---|---|---|---|---|"]
            bloque += [f"| {_celda(d)} | `{_celda(c)}` | {_celda(t)} | {_celda(k)} | {'sí' if o else 'no'} |"
                       for d, c, t, k, o in filas]
        else:
            bloque.append("Sin campos de entrada ni de salida declarados.")
        secciones.append("\n".join(bloque))

    salida = [
        "# Inventario de datos de la API",
        "",
        f"Generado con `{COMANDO_INVENTARIO}` desde los esquemas de `omega/esquemas_api.py`. No se edita a mano: "
        f"`tests/test_inventario_datos_api.py` falla si se desvía de la especificación. La especificación completa "
        f"está en `docs/api/openapi.json` (se regenera con `{COMANDO_ESPECIFICACION}`).",
        "",
        f"{len(operaciones)} operaciones, {total_filas} campos inventariados. La clasificación sale de "
        "`x-omega-datos` y «Obligatorio» indica si el campo es requerido dentro de su objeto.",
        "",
        "## Resumen por clasificación",
        "",
        "| Clasificación | Campos | Significado |",
        "|---|---|---|",
    ]
    for clase in [*esquemas_api.DATOS, SIN_CLASIFICAR]:
        if clase in por_clase:
            salida.append(f"| {clase} | {por_clase[clase]} | {_celda(esquemas_api.DATOS.get(clase, 'Campo sin `x-omega-datos`.'))} |")
    for clase, titulo in (("personal", "Datos personales"), ("credencial", "Credenciales")):
        salida += ["", f"### {titulo}: endpoints donde viajan", ""]
        for (metodo, camino), direcciones in sorted(donde.get(clase, {}).items()):
            salida.append(f"- `{metodo} {camino}`: {', '.join(sorted(direcciones))}")
        if clase not in donde:
            salida.append("Ninguno.")
    salida += ["", "## Rutas exentas", "",
               "Rutas de la API sin cuerpo JSON que describir, con el motivo:", ""]
    for (metodo, camino), motivo in sorted(esquemas_api.EXENTAS.items(), key=lambda e: (e[0][1], e[0][0])):
        salida.append(f"- `{metodo} {camino}`: {motivo}")
    salida += ["", "## Inconsistencias conocidas", "",
               "Particularidades que el esquema modela como campos opcionales o nulables, sin cambiar los handlers:", ""]
    salida += [f"- {texto}" for texto in INCONSISTENCIAS]
    salida += ["", "## Datos guardados en la base", "",
               "Lo que se guarda en SQLite, tabla por tabla y con la misma clasificación, está en "
               "[inventario-datos-bd.md](inventario-datos-bd.md) (se regenera con `python3 -m omega.inventario_bd`).",
               "", "## Detalle por endpoint", ""]
    salida.append("\n\n".join(secciones))
    return "\n".join(salida) + "\n"


def main(argumentos: list[str]) -> int:
    orden = argumentos[0] if argumentos else ""
    if orden == "inventario":
        ARCHIVO_INVENTARIO.write_text(inventario(), encoding="utf-8")
    elif orden == "especificacion":
        ARCHIVO_ESPECIFICACION.parent.mkdir(parents=True, exist_ok=True)
        ARCHIVO_ESPECIFICACION.write_text(serializar(especificacion()), encoding="utf-8")
    elif orden == "todo":
        # Los tres archivos generados de una vez: después de unir desa basta con este comando.
        from . import inventario_bd
        main(["especificacion"])
        main(["inventario"])
        inventario_bd.main([])
    elif orden == "":
        sys.stdout.write(serializar(especificacion()))
    else:
        print("Uso: python3 -m omega.openapi [inventario|especificacion|todo]", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
