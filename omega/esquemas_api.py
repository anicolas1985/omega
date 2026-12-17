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


def numero(datos: str, **extra) -> dict:
    return _hoja("number", datos, **extra)


def mapa(valor: dict, **extra) -> dict:
    """Objeto de claves libres (identificadores, nombres de motor) cuyos valores comparten un esquema."""
    return {"type": "object", "additionalProperties": valor, **extra}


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


def _usuario_publico() -> dict:
    from . import auth
    return objeto({
        "username": cadena("personal"),
        "display": cadena("personal"),
        "role": cadena("operativo", enum=list(auth.ROLES)),
        "source": cadena("operativo", enum=["local", "entra"], description="Origen de la cuenta."),
        "active": booleano("operativo"),
        "created": cadena("operativo", format="date-time"),
        "updated": cadena("operativo", format="date-time"),
        "locked": booleano("operativo", description="Bloqueada temporalmente por intentos fallidos."),
        "mfa": booleano("operativo", description="Tiene activa la verificación en dos pasos."),
    })


def _configuracion_sso() -> dict:
    return objeto({
        "tenant": cadena("configuracion", description="ID (GUID) del directorio de Entra; vacío si no se configuró."),
        "client_id": cadena("configuracion", description="ID (GUID) de la aplicación registrada en Entra."),
        "redirect_base": cadena("configuracion", description="URL base del Core, sin ruta."),
        "roles": mapa(cadena("configuracion"), description="Rol de Entra (clave) y rol de OMEGA (valor)."),
        "enabled": entero("configuracion", description="1 si el ingreso con Entra está habilitado, 0 si no."),
        "updated": cadena("operativo", format="date-time", description="Solo existe si alguien guardó la configuración."),
        "updated_by": cadena("personal", description="Solo existe si alguien guardó la configuración."),
        "secret_configurado": booleano("configuracion", description="Hay un secreto montado; el valor nunca se devuelve."),
        "listo": booleano("operativo"),
        "redirect_uri": cadena("configuracion"),
    }, requeridas=("tenant", "client_id", "redirect_base", "roles", "enabled", "secret_configurado", "listo",
                   "redirect_uri"))


def _sesion_y_acceso(sesion: dict) -> dict:
    from . import auth
    usuario = _usuario_publico()
    return {
        ("POST", "/api/session/password"): {
            "entrada": entrada(objeto({
                "current_password": cadena("credencial", format="password"),
                "new_password": cadena("credencial", format="password", minLength=12, maxLength=256),
            })),
            "salida": {"200": sesion},
        },
        ("POST", "/api/session/mfa/setup"): {
            "entrada": entrada(),
            "salida": {"200": objeto({
                "secret": cadena("credencial", description="Secreto TOTP en base32, para el alta en la app de autenticación."),
                "otpauth": cadena("credencial", description="URI otpauth con el mismo secreto."),
            })},
        },
        ("POST", "/api/session/mfa/enable"): {
            "entrada": entrada(objeto({"code": cadena("credencial", description="Código TOTP de 6 dígitos.")})),
            "salida": {"200": objeto({
                "enabled": booleano("operativo"),
                "recovery_codes": lista(cadena("credencial"), description="Códigos de recuperación; se muestran una sola vez."),
            })},
        },
        ("POST", "/api/session/mfa/disable"): {
            "entrada": entrada(objeto({
                "password": cadena("credencial", format="password"),
                "code": cadena("credencial", description="Código TOTP o código de recuperación."),
            })),
            "salida": {"200": objeto({"enabled": booleano("operativo")})},
        },
        ("GET", "/api/oidc/status"): {
            "entrada": entrada(),
            "salida": {"200": objeto({"enabled": booleano("publico"), "proveedor": cadena("publico")})},
        },
        ("GET", "/api/settings/sso"): {"entrada": entrada(), "salida": {"200": _configuracion_sso()}},
        ("POST", "/api/settings/sso"): {
            "entrada": entrada(objeto({
                "enabled": booleano("configuracion"),
                "tenant": cadena("configuracion", pattern="^[0-9a-fA-F-]{36}$|^$"),
                "client_id": cadena("configuracion", pattern="^[0-9a-fA-F-]{36}$|^$"),
                "redirect_base": cadena("configuracion"),
                "roles": mapa(cadena("configuracion"), description="Por omisión se usan los roles predefinidos."),
            }, requeridas=())),
            "salida": {"200": _configuracion_sso()},
        },
        ("GET", "/api/users"): {
            "entrada": entrada(),
            "salida": {"200": objeto({
                "users": lista(usuario),
                "roles": lista(cadena("operativo")),
            })},
        },
        ("POST", "/api/users"): {
            "entrada": entrada(objeto({
                "username": cadena("personal", pattern="^[a-z][a-z0-9._-]{2,31}$"),
                "display": cadena("personal", minLength=2, maxLength=80),
                "role": cadena("operativo", enum=list(auth.ROLES)),
                "password": cadena("credencial", format="password", minLength=12, maxLength=256),
            })),
            "salida": {"201": usuario},
        },
        ("POST", "/api/users/{usuario}"): {
            "entrada": entrada(objeto({
                "role": cadena("operativo", enum=list(auth.ROLES)),
                "active": booleano("operativo"),
                "password": cadena("credencial", format="password", minLength=12, maxLength=256),
                "mfa": booleano("operativo", description="Solo se admite false: desactiva la verificación en dos pasos."),
            }, requeridas=())),
            "salida": {"200": usuario},
        },
        ("POST", "/api/v3/users/{usuario}/scope"): {
            "entrada": entrada(objeto({
                "nodes": lista(cadena("operativo"), maxItems=200,
                               description="Identificadores de productos o colecciones del catálogo."),
            })),
            "salida": {"200": objeto({"scope": lista(cadena("operativo"))})},
        },
        ("GET", "/api/audit"): {
            "entrada": entrada(),
            "salida": {"200": objeto({"events": lista(objeto({
                "id": entero("operativo"),
                "at": cadena("operativo", format="date-time"),
                "actor": cadena("personal"),
                "action": cadena("operativo"),
                "resource": cadena("operativo", description="Recurso afectado: usuario, evaluación, repositorio, etc."),
                "detail": cadena("operativo"),
            }), description="Los últimos 300 eventos, del más nuevo al más viejo.")})},
        },
        ("POST", "/api/v3/pipeline-token"): {
            "entrada": entrada(objeto({
                "repository": cadena("operativo", description="Identificador del repositorio en el catálogo."),
                "action": cadena("operativo", enum=["rotate", "revoke"]),
            })),
            "salida": {"200": objeto({
                "token": anulable(cadena("credencial", description="Token de CI nuevo, visible solo ahora; null al revocar.")),
            })},
        },
        ("POST", "/api/settings/defectdojo/token"): _guardar_token(),
        ("POST", "/api/settings/git-tokens"): _guardar_token(repositorio=True),
    }


def _guardar_token(repositorio: bool = False) -> dict:
    propiedades = {
        "token": cadena("credencial", format="password", description="Solo de escritura: va a un Secret y no vuelve."),
        "quitar": booleano("operativo", description="true para borrar el token guardado."),
    }
    if repositorio:
        propiedades = {"repositorio": cadena("codigo-fuente", description="URL HTTPS del repositorio de GitHub o GitLab."),
                       **propiedades}
    return {
        "entrada": entrada(objeto(propiedades, requeridas=("repositorio",) if repositorio else ())),
        "salida": {
            "200": objeto({"guardado": booleano("operativo"), "aviso": cadena("operativo")}),
            "503": ERROR,
        },
    }


def _tabla() -> dict:
    sesion = _sesion_actual()
    return {
        **_sesion_y_acceso(sesion),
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
EXENTAS: dict[tuple[str, str], str] = {
    ("GET", "/api/oidc/login"): "Redirige (302) a Entra ID, o muestra una página HTML de error; no devuelve JSON.",
    ("GET", "/api/oidc/callback"): "Regreso desde Entra ID: redirige (302) a la interfaz o muestra una página HTML de error; "
                                   "no devuelve JSON.",
}

# Rutas de la API que todavía no se migraron. El test de cobertura exige que cada una esté acá o tenga
# esquema, y que ninguna figure en dos listas.
PENDIENTES = (
    ("GET", "/api/version"),
    ("GET", "/internal/input/{evaluacion}"),
    ("GET", "/internal/artifact/{evaluacion}/{motor}"),
    ("POST", "/internal/result/{evaluacion}/{motor}"),
    ("GET", "/api/settings/defectdojo"),
    ("POST", "/api/settings/defectdojo"),
    ("GET", "/api/settings/git-tokens"),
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
