"""Esquemas de entrada y salida de la API del Core, para inventariar qué datos maneja la solución.

Cada ruta de `RUTAS` (api.py) se asocia acá con el esquema JSON de lo que recibe (cuerpo y consulta) y de
lo que devuelve (por código de estado). `openapi.py` los publica en `components.schemas` y los referencia
con `$ref`, así que Swagger muestra qué entra y qué sale de cada endpoint.

Toda propiedad hoja lleva `x-omega-datos`, con un vocabulario cerrado (`DATOS`). Los helpers de abajo
exigen la clase como primer argumento, de modo que no se puede declarar un campo sin clasificarlo.

Una ruta de la API tiene que estar en `ESQUEMAS`, en `EXENTAS` (con el motivo) o en `PENDIENTES`, la lista
de las que todavía no se migraron. Lo verifica tests/test_esquemas_api.py.
"""
from __future__ import annotations

# Vocabulario cerrado de `x-omega-datos`. Se define solo acá.
DATOS = {
    "credencial": "Secreto que autentica o autoriza: contraseñas, tokens, códigos TOTP y de recuperación.",
    "personal": "Dato que identifica a una persona: usuario, nombre, correo, dirección de red.",
    "codigo-fuente": "Código, rutas de archivos o contenido de los repositorios analizados.",
    "hallazgo": "Resultado de un análisis de seguridad: vulnerabilidades, secretos detectados, evidencias.",
    "operativo": "Estado, identificadores, contadores y metadatos de funcionamiento de OMEGA.",
    "configuracion": "Ajustes de la instalación, de integraciones y de políticas.",
    "publico": "Información que el Core publica sin sesión.",
}

CLAVE = "x-omega-datos"


def _hoja(tipo: str, datos: str, **extra) -> dict:
    if datos not in DATOS:
        raise ValueError(f"Clase de datos desconocida: {datos!r}")
    return {"type": tipo, CLAVE: datos, **extra}


def cadena(datos: str, **extra) -> dict:
    return _hoja("string", datos, **extra)


def entero(datos: str, **extra) -> dict:
    return _hoja("integer", datos, **extra)


def booleano(datos: str, **extra) -> dict:
    return _hoja("boolean", datos, **extra)


def libre(datos: str, **extra) -> dict:
    """Objeto de forma abierta (sin propiedades declaradas); se clasifica completo."""
    return _hoja("object", datos, additionalProperties=True, **extra)


def lista(items: dict, **extra) -> dict:
    return {"type": "array", "items": items, **extra}


def objeto(propiedades: dict, requeridas: tuple[str, ...] | None = None, **extra) -> dict:
    """Objeto cerrado: sin propiedades extra. Por omisión todas son requeridas."""
    requeridas = tuple(propiedades) if requeridas is None else requeridas
    esquema = {"type": "object", "properties": propiedades, "additionalProperties": False, **extra}
    if requeridas:
        esquema["required"] = list(requeridas)
    return esquema


def anulable(esquema: dict) -> dict:
    return {**esquema, "nullable": True}


def entrada(cuerpo: dict | None = None, consulta: dict | None = None) -> dict:
    """`cuerpo`: esquema JSON del cuerpo. `consulta`: {parámetro: clase de datos}."""
    return {"cuerpo": cuerpo, "consulta": consulta or {}}


# --------------------------------------------------------------------------- piezas comunes

def _sesion_actual() -> dict:
    from . import auth
    return objeto({
        "username": cadena("personal"),
        "display": cadena("personal"),
        "role": cadena("operativo", enum=list(auth.ROLES)),
        "source": cadena("operativo"),
        "permissions": lista(cadena("operativo")),
        "must_change_password": booleano("operativo"),
        "mfa": booleano("operativo"),
    })


ERROR = objeto({"error": cadena("operativo")}, additionalProperties=True)  # Algunos errores suman campos.


def _tabla() -> dict:
    sesion = _sesion_actual()
    return {
        ("GET", "/salud"): {
            "entrada": entrada(),
            "salida": {"200": objeto({"status": cadena("publico"), "component": cadena("publico"),
                                      "release": cadena("publico")})},
        },
        ("GET", "/api/session"): {"entrada": entrada(), "salida": {"200": sesion}},
        ("POST", "/api/session"): {
            "entrada": entrada(objeto({
                "username": cadena("personal"),
                "password": cadena("credencial", format="password"),
                "code": cadena("credencial"),
            }, requeridas=("username", "password"))),
            "salida": {
                "200": sesion,
                "401": objeto({"error": cadena("operativo"), "mfa_required": booleano("operativo")},
                              requeridas=("error",)),
            },
        },
        ("POST", "/api/session/logout"): {
            "entrada": entrada(),
            "salida": {"200": objeto({"closed": booleano("operativo")})},
        },
        ("GET", "/api/openapi.json"): {
            "entrada": entrada(),
            "salida": {"200": objeto({
                "openapi": cadena("operativo"),
                "info": libre("operativo"),
                "servers": lista(libre("operativo")),
                "tags": lista(libre("operativo")),
                "paths": libre("operativo"),
                "components": libre("operativo"),
            })},
        },
    }


# (método, plantilla OpenAPI) -> {"entrada": entrada(...), "salida": {código: esquema}}
ESQUEMAS = _tabla()

# (método, plantilla) -> motivo por el que la ruta no tiene esquema JSON (p. ej. binarios o redirecciones).
EXENTAS: dict[tuple[str, str], str] = {}

# Rutas de la API que todavía no se migraron. El test de cobertura exige que cada una esté acá o tenga
# esquema, y que ninguna figure en dos listas.
PENDIENTES = (
    ("GET", "/api/version"),
    ("GET", "/internal/input/{evaluacion}"),
    ("GET", "/internal/artifact/{evaluacion}/{motor}"),
    ("POST", "/internal/result/{evaluacion}/{motor}"),
    ("POST", "/api/session/password"),
    ("POST", "/api/session/mfa/setup"),
    ("POST", "/api/session/mfa/enable"),
    ("POST", "/api/session/mfa/disable"),
    ("GET", "/api/oidc/status"),
    ("GET", "/api/oidc/login"),
    ("GET", "/api/oidc/callback"),
    ("GET", "/api/settings/sso"),
    ("POST", "/api/settings/sso"),
    ("GET", "/api/users"),
    ("POST", "/api/users"),
    ("POST", "/api/users/{usuario}"),
    ("POST", "/api/v3/users/{usuario}/scope"),
    ("GET", "/api/audit"),
    ("GET", "/api/settings/defectdojo"),
    ("POST", "/api/settings/defectdojo"),
    ("POST", "/api/settings/defectdojo/token"),
    ("GET", "/api/settings/git-tokens"),
    ("POST", "/api/settings/git-tokens"),
    ("GET", "/api/evaluations/{evaluacion}/defectdojo"),
    ("POST", "/api/evaluations/{evaluacion}/defectdojo"),
    ("GET", "/api/evaluations/{evaluacion}/defectdojo/resumen"),
    ("GET", "/api/evaluations/{evaluacion}/dast"),
    ("POST", "/api/evaluations/{evaluacion}/dast"),
    ("GET", "/api/settings/almacenamiento"),
    ("POST", "/api/settings/almacenamiento"),
    ("POST", "/api/settings/almacenamiento/limpiar"),
    ("GET", "/api/settings/inteligencia"),
    ("POST", "/api/settings/inteligencia"),
    ("POST", "/api/settings/inteligencia/refresh"),
    ("GET", "/api/v3/git-providers"),
    ("POST", "/api/v3/git-providers"),
    ("GET", "/api/evaluations/{evaluacion}/gate"),
    ("GET", "/api/v3/pipeline"),
    ("POST", "/api/v3/pipeline-token"),
    ("GET", "/api/v3/variants"),
    ("GET", "/api/v3/schedules"),
    ("GET", "/api/v3/backlog"),
    ("GET", "/api/v3/findings-search"),
    ("GET", "/api/v3/controls"),
    ("POST", "/api/v3/controls"),
    ("POST", "/api/v3/controls/{control}/test"),
    ("POST", "/api/v3/controls/{control}/command"),
    ("GET", "/api/v3/evaluations"),
    ("GET", "/api/v3/overview"),
    ("POST", "/api/v3/dashboard"),
    ("POST", "/api/v3/schedules"),
    ("POST", "/api/v3/schedule-pause"),
    ("POST", "/api/v3/schedule-resume"),
    ("POST", "/api/v3/schedule-delete"),
    ("POST", "/api/v3/repeat"),
    ("POST", "/api/v3/inspect-git"),
    ("POST", "/api/v3/inspect"),
    ("POST", "/api/v3/revise-technologies"),
    ("POST", "/api/v3/variant-preview"),
    ("POST", "/api/v3/variants"),
    ("POST", "/api/v3/profiles"),
    ("POST", "/api/v3/launch"),
    ("GET", "/api/catalog"),
    ("POST", "/api/catalog"),
    ("POST", "/api/catalog/collections"),
    ("POST", "/api/v3/production-branch"),
    ("GET", "/api/v3/repositories/{repositorio}/{vista}"),
    ("GET", "/api/architectures/{repositorio}"),
    ("POST", "/api/architectures/{repositorio}"),
    ("POST", "/api/architectures/{repositorio}/reconcile"),
    ("GET", "/api/evaluations"),
    ("POST", "/api/evaluations"),
    ("POST", "/api/evaluations/{evaluacion}/cancel"),
    ("POST", "/api/evaluations/{evaluacion}/delete"),
    ("GET", "/api/evaluations/{evaluacion}/runtime-contract"),
    ("GET", "/api/evaluations/{evaluacion}/normalized"),
    ("GET", "/api/evaluations/{evaluacion}/reports/{informe}"),
    ("GET", "/api/evaluations/{evaluacion}"),
    ("GET", "/api/evaluations/{evaluacion}/artifacts/{motor}"),
)


def esquema_de(metodo: str, camino: str) -> dict | None:
    return ESQUEMAS.get((metodo.upper(), camino))


def nombre_componente(operacion_id: str, parte: str) -> str:
    """Nombre en `components.schemas`: «postApiSession» + «Entrada» -> «PostApiSessionEntrada»."""
    return operacion_id[:1].upper() + operacion_id[1:] + parte
