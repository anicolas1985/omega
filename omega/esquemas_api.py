"""Esquemas de entrada y salida de la API del Core, para inventariar qué datos maneja la solución.

Cada ruta de `RUTAS` (api.py) se asocia acá con el esquema JSON de lo que recibe (cuerpo y consulta) y de
lo que devuelve (por código de estado). `openapi.py` los publica en `components.schemas` y los referencia
con `$ref`, así que Swagger muestra qué entra y qué sale de cada endpoint.

Toda propiedad hoja lleva `x-omega-datos`, con un vocabulario cerrado (`DATOS`). Los helpers de abajo
exigen la clase como primer argumento, de modo que no se puede declarar un campo sin clasificarlo.

Una ruta de la API tiene que estar en `ESQUEMAS` o en `EXENTAS` (con el motivo: solo las que no tienen un cuerpo
JSON que describir, como una redirección o un ZIP). `PENDIENTES` quedó vacía y el test la exige vacía. Lo verifica
tests/test_esquemas_api.py, que además recorre las rutas con datos sembrados (ops/omega/inferir_esquemas.py) y
valida cada respuesta real contra su esquema.
"""
from __future__ import annotations

from .plazos import ESTADOS as PLAZO_ESTADOS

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


def cualquiera(datos: str, **extra) -> dict:
    """Valor de cualquier tipo JSON (por ejemplo, el texto o el número de una línea de código)."""
    if datos not in DATOS:
        raise ValueError(f"Clase de datos desconocida: {datos!r}")
    return {CLAVE: datos, **extra}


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


def anulable(esquema: dict, **extra) -> dict:
    return {**esquema, "nullable": True, **extra}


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


ERROR = objeto({"error": cadena("operativo")})  # Cerrado: el único error con campo extra (`mfa_required`) tiene su propio esquema.
PR_PROMOCION = objeto({"number": entero("operativo"), "title": cadena("operativo"), "url": cadena("operativo"),
                       "draft": booleano("operativo"), "created": cadena("operativo"), "author": cadena("personal")})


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
                "actor": cadena("personal", description="Quien actuó. En inicios de sesión fallidos es lo que se tipeó "
                                                        "en el campo de usuario (hasta 32 caracteres) y puede contener una contraseña."),
                "action": cadena("operativo"),
                "resource": cadena("personal", description="Recurso afectado: nombre de usuario en las acciones de "
                                                           "usuarios, MFA y alcance; evaluación o repositorio en el resto (campo mixto)."),
                "detail": cadena("personal", description="Texto libre; en eventos de sesión incluye `ip=<dirección>` (campo mixto)."),
            }), description="Los últimos 300 eventos, del más nuevo al más viejo."),
                "env": cadena("configuracion", description="Entorno del registro (omega-prod u omega-desa).")})},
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
    }


def _guardar_token() -> dict:
    propiedades = {
        "token": cadena("credencial", format="password", description="Solo de escritura: va a un Secret y no vuelve."),
        "quitar": booleano("operativo", description="true para borrar el token guardado."),
    }
    return {
        "entrada": entrada(objeto(propiedades, requeridas=())),
        "salida": {
            "200": objeto({"guardado": booleano("operativo"), "aviso": cadena("operativo")}),
            "503": ERROR,
        },
    }


def _secreto_boveda() -> dict:
    """Metadatos de un secreto de la bóveda (§3). El valor no está en ningún esquema de salida."""
    return objeto({
        "alias": cadena("configuracion"), "kind": cadena("configuracion"), "env": cadena("configuracion"),
        "source_match": cadena("configuracion"), "created_at": cadena("operativo"),
        "rotated_at": anulable(cadena("operativo")),
        "last_test": cadena("operativo", enum=["OK", "FAIL", "EXPIRED", "UNVERIFIED"]),
    })


# --------------------------------------------------------------------------- evaluaciones, fuentes y pipeline

ESTADOS = ["queued", "running", "cancelling", "cancelled", "succeeded", "partial", "failed", "blocked",
           "timed_out", "interrupted"]
PRIORIDADES = ["critica", "alta", "normal", "baja"]
ID_ENTRADA = "^(src-[a-f0-9]{20}|demo)$"
ID_EVALUACION = "^ev-[a-f0-9]{20}$"
ID_CATALOGO = "^cat-[a-f0-9]{20}$"


def _evaluacion_publica(**extra) -> dict:
    """Campos de `data.public`. Los vínculos con el catálogo son null en las evaluaciones sin repositorio."""
    return objeto({
        "id": cadena("operativo"),
        "input_id": cadena("operativo", description="Fuente analizada: «src-…» o «demo»."),
        "priority": cadena("operativo", enum=PRIORIDADES),
        "state": cadena("operativo", enum=ESTADOS),
        "note": cadena("operativo"),
        "created": cadena("operativo", format="date-time"),
        "updated": cadena("operativo", format="date-time"),
        "repository_id": anulable(cadena("operativo")),
        "repository": anulable(cadena("codigo-fuente")),
        "component": anulable(cadena("operativo")),
        "product": anulable(cadena("operativo")),
        "source_name": cadena("codigo-fuente"),
        "branch": cadena("codigo-fuente"),
        **extra,
    })


def _artefactos() -> dict:
    return lista(objeto({
        "motor": cadena("operativo"),
        "sha256": cadena("operativo"),
        "created": cadena("operativo", format="date-time"),
    }))


def _evaluacion_detalle() -> dict:
    tarea = objeto({
        "motor": cadena("operativo"),
        "stage": cadena("operativo"),
        "state": cadena("operativo"),
        "started": anulable(cadena("operativo", format="date-time")),
        "finished": anulable(cadena("operativo", format="date-time")),
        "detail": anulable(cadena("operativo")),
        "exit_code": anulable(entero("operativo")),
        "heartbeat": anulable(cadena("operativo", format="date-time")),
        "job": anulable(cadena("operativo")),
        "execution_details": anulable(libre("operativo")),
        "duration_s": anulable(numero("operativo")),
    })
    campos = _evaluacion_publica(
        artifacts=_artefactos(),
        motors=lista(cadena("operativo")),
        checks=anulable(lista(cadena("operativo"), description="Controles elegidos; null si la evaluación no los fijó.")),
        dependencies=mapa(lista(cadena("operativo")), description="Motor y motores de los que depende."),
        functions=mapa(lista(cadena("operativo")), description="Motor y la función que cumple en esta evaluación."),
        tasks=lista(tarea),
        revision=anulable(objeto({
            "repository": cadena("codigo-fuente"),
            "revision": cadena("codigo-fuente"),
            "requested_ref": cadena("codigo-fuente"),
        }, description="Origen Git de la fuente; null si se cargó un ZIP.")),
        requested_by=anulable(cadena("personal", description="Quien creó la evaluación; null si no hay registro.")),
    )
    return campos


def _plan_de_analisis(**extra) -> dict:
    lista_de_texto = lista(cadena("operativo"))
    return objeto({
        "coverage_gaps": lista(lista(cadena("operativo")), description="Pares [grupo, detalle] de funciones sin herramienta."),
        "checks": lista(objeto({
            "id": cadena("operativo"),
            "label": cadena("operativo"),
            "motor": cadena("operativo"),
            "reason": cadena("operativo"),
            "detectado": lista(cadena("codigo-fuente"), description="Archivos o tecnologías que justifican el control."),
        })),
        "profile": objeto({
            "lenguajes": lista_de_texto,
            "tecnologias": lista_de_texto,
            "openapi": lista(cadena("codigo-fuente")),
            "node_sin_lock": lista(cadena("codigo-fuente")),
            "movil": booleano("operativo"),
            "archivos": entero("operativo"),
            "truncado": booleano("operativo"),
            "marcos_iac": lista_de_texto,
        }),
        "dependencies": mapa(lista_de_texto, description="Motor y motores de los que depende."),
        "scans": lista(objeto({"motor": cadena("operativo"), "label": cadena("operativo"), "reason": cadena("operativo")})),
        "opciones": objeto({
            "lenguajes": lista_de_texto,
            "tecnologias": lista_de_texto,
            "marcos_iac": lista_de_texto,
        }),
        **extra,
    }, requeridas=("coverage_gaps", "checks", "profile", "dependencies", "scans", "opciones"))


def _conteo_plazos() -> dict:
    return objeto({k: entero("hallazgo") for k in PLAZO_ESTADOS},
                  description="Hallazgos por estado de su plazo de remediación; null en el análisis sin enriquecer.")


def _metricas() -> dict:
    """Métricas de remediación (omega/plazos.py): resolución, abiertos y tendencia."""
    return objeto({
        "resueltos": entero("hallazgo"),
        "mediana_dias_resolucion": anulable(numero("hallazgo")),
        "resolucion_por_prioridad": mapa(objeto({"resueltos": entero("hallazgo"),
                                                 "mediana_dias": anulable(numero("hallazgo"))})),
        "abiertos": entero("hallazgo"),
        "abiertos_por_severidad": mapa(entero("hallazgo")),
        "plazos": mapa(entero("hallazgo"), description="Abiertos por estado de plazo."),
        "tendencia": lista(objeto({"fecha": cadena("operativo", format="date-time"), "abiertos": entero("hallazgo")})),
    })


def _hallazgo(**extra) -> dict:
    """Hallazgo normalizado. Cada motor suma campos propios, por eso el objeto admite propiedades extra."""
    return objeto({
        "id": cadena("hallazgo"),
        "engine": cadena("operativo"),
        "capability": cadena("operativo"),
        "rule": cadena("hallazgo"),
        "message": cadena("hallazgo"),
        "severity": cadena("hallazgo", enum=["critica", "alta", "media", "baja", "informativa", "indeterminada"]),
        "priority": cadena("hallazgo", description="P0 a P4, o «pendiente_contexto» antes de priorizar."),
        "path": cadena("codigo-fuente"),
        "line": anulable(entero("codigo-fuente")),
        "framework": cadena("operativo"),
        "remediation": cadena("hallazgo"),
        "cve": cadena("hallazgo"),
        "package": cadena("codigo-fuente"),
        "installed": cadena("codigo-fuente"),
        "fixed": cadena("codigo-fuente"),
        "description": cadena("hallazgo"),
        "references": lista(cadena("hallazgo")),
        "excepcion": anulable(libre("hallazgo")),
        "en_kev": booleano("hallazgo"),
        "kev_fecha": anulable(cadena("hallazgo")),
        "ransomware": booleano("hallazgo"),
        "epss": anulable(numero("hallazgo")),
        "epss_percentil": anulable(numero("hallazgo")),
        "nuevo": booleano("operativo", description="No estaba en la evaluación anterior del repositorio."),
        "regla_bloqueante": booleano("operativo", description="Regla marcada bloqueante en la biblioteca: el gate OPA rechaza."),
        "estado_regla": cadena("operativo", enum=["bloqueante"]),
        "detectado": cadena("operativo", format="date-time",
                            description="Primera evaluación del repositorio, sin cortes, en la que apareció."),
        "due_days": anulable(entero("hallazgo"), description="Plazo en días según la prioridad (omega/plazos.py)."),
        "vence": anulable(cadena("operativo", format="date-time")),
        "plazo_estado": anulable(cadena("operativo", enum=list(PLAZO_ESTADOS))),
        "resuelto": anulable(cadena("operativo", format="date-time"),
                             description="Evaluación posterior que ya no lo trae, si la hay."),
        **extra,
    }, requeridas=("id", "engine", "capability", "rule", "message", "severity", "priority", "path", "line"),
        additionalProperties=True)


def _analisis_normalizado() -> dict:
    cobertura = objeto({
        "motores": lista(cadena("operativo")),
        "estado": cadena("operativo", enum=["sin_cobertura", "cubierta", "sin_evidencia", "experimental", "skipped"]),
    })
    return objeto({
        "id": cadena("operativo"),
        "created": cadena("operativo", format="date-time"),
        "state": cadena("operativo", enum=ESTADOS),
        "artefactos_completos": booleano("operativo"),
        "curls_no_ejecutadas": entero("operativo", description="Pruebas HTTP ad-hoc que no pudieron ejecutarse; con más de 0 "
                                                               "la cobertura es incompleta y el riesgo no las refleja."),
        "dast_motor": anulable(libre("hallazgo")),
        "status": cadena("operativo", enum=["completa", "parcial"]),
        "context": anulable(libre("operativo"), description="Linaje del repositorio en el catálogo; null sin repositorio."),
        "branch": cadena("codigo-fuente"),
        "source_name": cadena("codigo-fuente"),
        "engines": lista(cadena("operativo")),
        "not_evaluated": lista(cadena("operativo")),
        "artifacts": _artefactos(),
        "coverage": mapa(cobertura, description="Capacidad (SBOM, SCA, SAST, ...) y su cobertura."),
        "findings": lista(_hallazgo()),
        "priority_counts": mapa(entero("hallazgo"), description="Cantidad de hallazgos activos por prioridad P0 a P4."),
        "risk_level": cadena("hallazgo"),
        "risk_reason": cadena("hallazgo"),
        "intelligence": objeto({
            "enabled": booleano("configuracion"),
            "kev": anulable(libre("configuracion")),
            "epss": anulable(libre("configuracion")),
            "umbral_epss": numero("configuracion"),
            "fuentes": mapa(cadena("configuracion")),
        }, requeridas=("enabled", "kev", "epss")),
        "previous_evaluation": booleano("operativo"),
        "source_type": cadena("operativo", description="github, gitlab o zip (§4)."),
        "secret_alias_used": anulable(cadena("configuracion", description="Alias de la bóveda; nunca el valor.")),
        "commit": anulable(cadena("codigo-fuente", description="Commit resuelto de la fuente Git; nulo si la fuente es un archivo.")),
        "source_sha256": anulable(cadena("codigo-fuente", description="SHA-256 del insumo guardado; nulo si no se registró.")),
        "tools": lista(objeto({
            "motor": cadena("operativo"),
            "label": cadena("operativo"),
            "capabilities": lista(cadena("operativo")),
            "image": cadena("configuracion"),
            "estado": cadena("operativo"),
            "bases": cadena("configuracion"),
        })),
        "new_findings": entero("hallazgo"),
        "plazos": anulable(_conteo_plazos()),
        "metricas": anulable(_metricas(), description="Del repositorio y la rama hasta esta evaluación; null sin enriquecer."),
        "reglas_deshabilitadas": mapa(entero("operativo"), description="Hallazgos descartados por regla deshabilitada en "
                                                                      "la biblioteca de reglas, por id de regla."),
        "findings_count": entero("hallazgo"),
        "components_count": entero("operativo"),
        "limitations": lista(cadena("operativo")),
    })


def _compuerta() -> dict:
    control = objeto({
        "evaluation_id": cadena("operativo"),
        "engine": cadena("operativo"),
        "variant": cadena("operativo"),
        "blocking": booleano("configuracion"),
        "status": cadena("operativo", enum=["running", "findings", "clear", "failed", "incomplete"]),
        "complete": booleano("operativo"),
        "findings": entero("hallazgo"),
        "first_finding": anulable(cadena("hallazgo")),
    })
    return objeto({
        "evaluation_id": cadena("operativo"),
        "status": cadena("operativo", enum=["approved", "not_approved", "running", "incomplete"]),
        "controls": lista(control),
        "blocking_failures": lista(control),
        "incomplete_controls": lista(control),
        "report_url": cadena("operativo"),
    })


def _evaluaciones() -> dict:
    publica = _evaluacion_publica()
    plan = _plan_de_analisis()
    listado = objeto({"evaluations": lista(publica)})
    return {
        ("GET", "/api/evaluations"): {
            "entrada": entrada(consulta={"repository": "operativo"}),
            "salida": {"200": listado},
        },
        ("GET", "/api/v3/evaluations"): {"entrada": entrada(), "salida": {"200": objeto({"evaluations": lista(_evaluacion_publica(
            source_type=cadena("operativo", description="zip o el proveedor git* de la fuente."),
            secret_alias=anulable(cadena("configuracion", description="Alias de la bóveda usado (secretAliasUsed); nunca el valor."))))})}},
        ("GET", "/api/evaluations/{evaluacion}/opa"): {
            "entrada": entrada(consulta={"fail_on": "operativo"}),
            "salida": {"200": objeto({
                "evaluation_id": cadena("operativo"),
                "fail_on": cadena("operativo", enum=["critica", "alta", "media", "baja"]),
                "exit_code": entero("operativo", enum=[0, 1, 2], description="0 pasa, 1 error técnico, 2 violación."),
                "deny": lista(cadena("operativo")),
            }), "404": ERROR},
        },
        ("POST", "/api/evaluations"): {
            "entrada": entrada(objeto({
                "input_id": cadena("operativo", pattern=ID_ENTRADA),
                "priority": cadena("operativo", enum=PRIORIDADES),
                "repository_id": anulable(cadena("operativo", pattern=ID_CATALOGO)),
                "source_name": cadena("codigo-fuente"),
                "branch": cadena("codigo-fuente"),
                "motors": anulable(lista(cadena("operativo"))),
                "checks": anulable(lista(cadena("operativo"))),
            }, requeridas=("input_id", "priority"))),
            "salida": {"201": objeto({"id": cadena("operativo"), "state": cadena("operativo", enum=ESTADOS)})},
        },
        ("GET", "/api/evaluations/{evaluacion}"): {"entrada": entrada(), "salida": {"200": _evaluacion_detalle()}},
        ("POST", "/api/evaluations/{evaluacion}/cancel"): {
            "entrada": entrada(),
            "salida": {"200": objeto({"requested": booleano("operativo"), "state": cadena("operativo", enum=ESTADOS)})},
        },
        ("POST", "/api/evaluations/{evaluacion}/delete"): {
            "entrada": entrada(objeto({"confirm": booleano("operativo", description="Tiene que ser true.")})),
            "salida": {
                "200": objeto({"deleted": booleano("operativo"), "cleanup_pending": booleano("operativo")}),
                "409": ERROR,
            },
        },
        ("GET", "/api/evaluations/{evaluacion}/runtime-contract"): {
            "entrada": entrada(),
            "salida": {"200": objeto({
                "schema": cadena("operativo", enum=["omega.runtime.v1"]),
                "evaluation": cadena("operativo"),
                "product": anulable(cadena("operativo")),
                "component": anulable(cadena("operativo")),
                "branch": cadena("codigo-fuente"),
                "repository": anulable(cadena("codigo-fuente")),
                "commit": anulable(cadena("codigo-fuente")),
                "state": cadena("operativo", enum=ESTADOS),
                "artifacts": _artefactos(),
            })},
        },
        ("GET", "/api/evaluations/{evaluacion}/normalized"): {
            "entrada": entrada(),
            "salida": {"200": _analisis_normalizado()},
        },
        ("GET", "/api/evaluations/{evaluacion}/gate"): {"entrada": entrada(), "salida": {"200": _compuerta()}},
        ("GET", "/api/evaluations/{evaluacion}/artifacts/{motor}"): {
            "entrada": entrada(),
            "salida": {"200": libre("hallazgo", description="Evidencia cruda del motor (SARIF, SBOM u otro JSON propio).")},
        },
        ("GET", "/api/v3/pipeline"): {
            "entrada": entrada(),
            "salida": {"200": objeto({"evaluations": lista(objeto({
                "id": cadena("operativo"),
                "repository_id": anulable(cadena("operativo")),
                "repository": anulable(cadena("codigo-fuente")),
                "source_name": cadena("codigo-fuente"),
                "branch": cadena("codigo-fuente"),
                "created": cadena("operativo", format="date-time"),
                "revision": anulable(cadena("codigo-fuente")),
                "profile": anulable(cadena("operativo")),
            }), description="Las últimas 100 evaluaciones lanzadas desde el plan de análisis.")})},
        },
        ("POST", "/api/v3/inspect"): {"entrada": entrada(), "salida": {"201": _plan_de_analisis(
            input_id=cadena("operativo"), source_type=cadena("operativo", enum=["zip", "tar", "openapi-spec"]))}},
        ("POST", "/api/v3/inspect-git"): {
            "entrada": entrada(objeto({
                "provider": cadena("configuracion", enum=["git", "github", "gitlab", "bitbucket", "azure-devops-git"]),
                "project": cadena("codigo-fuente", description="«grupo/repositorio» o la URL HTTPS del proveedor."),
                "branch": cadena("codigo-fuente", maxLength=160),
                "secret_alias": cadena("configuracion", description="Alias git* de la bóveda del entorno (§4); opcional: sin alias la fuente se baja de forma anónima (repositorios públicos) y se registra como «anónimo»."),
                "history": booleano("configuracion", description="Clonar con historial completo (incluye .git) para buscar secretos en commits anteriores."),
            }, requeridas=("provider", "project"))),
            "salida": {"201": _plan_de_analisis(
                input_id=cadena("operativo"),
                repository=cadena("codigo-fuente"),
                commit=cadena("codigo-fuente", pattern="^[a-f0-9]{40}$"),
                history=booleano("configuracion"),
                source_type=cadena("operativo"),
                secretAliasUsed=cadena("configuracion"))},
        },
        ("POST", "/api/v3/revise-technologies"): {
            "entrada": entrada(objeto({
                "input_id": cadena("operativo", pattern="^src-[a-f0-9]{20}$"),
                "lenguajes": lista(cadena("operativo"), maxItems=100),
                "tecnologias": lista(cadena("operativo"), maxItems=100),
                "marcos_iac": lista(cadena("operativo"), maxItems=100),
            }, requeridas=("input_id",))),
            "salida": {"200": plan},
        },
        ("POST", "/api/v3/launch"): {
            "entrada": entrada(objeto({
                "input_id": cadena("operativo", pattern=ID_ENTRADA),
                "selection": mapa(anulable(booleano("configuracion")), minProperties=1, maxProperties=128,
                                  description="Control y, si se da, si bloquea (true) o no (false); null usa el valor del control."),
                "profile_id": cadena("operativo"),
                "repository_id": anulable(cadena("operativo", pattern=ID_CATALOGO)),
                "source_name": cadena("codigo-fuente"),
                "branch": cadena("codigo-fuente"),
                "priority": cadena("operativo", enum=PRIORIDADES),
                "defectdojo": booleano("configuracion", description="Enviar el resultado a DefectDojo al terminar."),
            }, requeridas=("input_id",))),
            "salida": {"201": objeto({"id": cadena("operativo")})},
        },
    }


# --------------------------------------------------------------------------- informes, paneles y búsqueda

def _aviso(**extra) -> dict:
    """Aviso de hallazgos críticos de una evaluación (prioridad P0/P1 o severidad crítica, sin excepciones)."""
    return objeto({
        "evaluation_id": cadena("operativo"), "created": cadena("operativo", format="date-time"),
        "criticos": entero("hallazgo"), "nuevos": entero("hallazgo"),
        "prioridades": objeto({"P0": entero("hallazgo"), "P1": entero("hallazgo"), "critica": entero("hallazgo")}),
        "visto_por": anulable(cadena("personal")), "visto": anulable(cadena("operativo", format="date-time")),
        "canal": cadena("operativo", enum=["sin_canal", "enviado", "error"]),
        "intentos": entero("operativo"), "canal_detalle": cadena("operativo"), **extra})


def _avisos_ajustes() -> dict:
    return objeto({
        "webhook_configurado": booleano("configuracion"),
        "webhook_host": cadena("configuracion", description="Solo el host: la URL completa nunca se devuelve."),
        "en_boveda": booleano("configuracion", description="La URL está cifrada en la bóveda y no en la base."),
        "updated": anulable(cadena("operativo", format="date-time")),
        "updated_by": anulable(cadena("personal")),
    })


def _version_informe(con_contenido: bool = False) -> dict:
    """Versión congelada de un informe con su registro de aprobación (cuatro ojos)."""
    from . import informes_guardados
    persona = lambda: anulable(cadena("personal"))
    momento = lambda: anulable(cadena("operativo", format="date-time"))
    propiedades = {
        "id": cadena("operativo"), "evaluation_id": cadena("operativo"),
        "kind": cadena("operativo", enum=list(informes_guardados.KINDS)), "title": cadena("operativo"),
        "version": entero("operativo"), "state": cadena("operativo", enum=list(informes_guardados.STATES)),
        "partial": booleano("operativo"), "sha256": cadena("operativo", description="Huella del contenido congelado."),
        "created_by": cadena("personal"), "created": cadena("operativo", format="date-time"),
        "submitted_by": persona(), "submitted": momento(), "reviewed_by": persona(), "reviewed": momento(),
        "justification": cadena("operativo"), "published_by": persona(), "published": momento(),
    }
    if con_contenido:
        propiedades["content"] = _informe()
    return objeto(propiedades)


def _informe() -> dict:
    """Informe en JSON: el análisis normalizado más lo propio de cada tipo (ejecutivo, técnico, remediación)."""
    base = _analisis_normalizado()
    propiedades = dict(base["properties"])
    propiedades.update({
        "report_type": cadena("operativo", enum=["ejecutivo", "tecnico", "remediacion"]),
        "generated_at": cadena("operativo", format="date-time"),
        "summary": objeto({
            "evaluaciones": entero("operativo"),
            "hallazgos_observados": entero("hallazgo"),
            "componentes_inventariados": entero("operativo"),
            "motores_con_evidencia": entero("operativo"),
            "motores_no_evaluados": lista(cadena("operativo")),
            "mensaje": cadena("operativo"),
            "veredicto": cadena("hallazgo", enum=["No apto", "Apto con condiciones", "Apto en lo evaluado", "Evaluación incompleta"]),
            "decision": cadena("hallazgo"),
            "riesgo": cadena("hallazgo"),
            "motivo_riesgo": cadena("hallazgo"),
            "severidades": mapa(entero("hallazgo"), description="Cantidad por severidad; solo las que aparecen."),
            "temas": lista(objeto({"tema": cadena("hallazgo"), "prioridad": cadena("hallazgo"),
                                   "hallazgos": entero("hallazgo")}), description="Hasta cinco causas, la más prioritaria primero."),
            "plazos": anulable(_conteo_plazos()),
            "metricas": anulable(_metricas()),
        }, requeridas=("evaluaciones", "hallazgos_observados", "componentes_inventariados", "motores_con_evidencia",
                       "motores_no_evaluados", "mensaje", "veredicto", "decision", "riesgo", "motivo_riesgo",
                       "severidades", "temas"), description="Solo en el informe ejecutivo."),
        "fragmentos": mapa(objeto({
            "lineas": lista(lista(cualquiera("codigo-fuente")), description="Pares [número de línea, texto]; los secretos van enmascarados."),
            "marcada": entero("codigo-fuente"),
            "archivo": cadena("codigo-fuente"),
        }), description="Solo en el informe técnico. Clave «archivo:línea»."),
        "curls": lista(_resultado_evaluacion(paso_resultado=True),
                       description="Solo en el informe técnico y si hay pruebas curl. Sin la captura SVG: se baja de "
                                   "/api/evaluations/{id}/curls/{prueba}/captura.svg."),
        "openapi_document": libre("codigo-fuente", description="Contrato OpenAPI conservado al crear la evaluación."),
        "alcance_datos": objeto({
            "operaciones": entero("operativo"),
            "con_datos": entero("operativo"),
            "con_diferencias": entero("operativo"),
        }, description="Solo en el informe técnico con contrato conservado; cobertura documental, no validación dinámica."),
        "source_inventory": objeto({
            "fields": lista(libre("codigo-fuente")),
            "parts": lista(objeto({
                "id": cadena("operativo"),
                "carpeta": cadena("codigo-fuente"),
                "lenguaje": cadena("operativo"),
                "tipo": cadena("operativo"),
                "nombre": cadena("codigo-fuente"),
                "produccion": booleano("operativo"),
            })),
            "endpoints": lista(libre("codigo-fuente")),
            "skipped": entero("operativo"),
            "hygiene": lista(lista(cadena("codigo-fuente"))),
            "destinations": lista(libre("codigo-fuente")),
            "crypto_files": lista(libre("codigo-fuente")),
        }, requeridas=(), description="Solo en el informe técnico."),
        "actions": lista(objeto({
            "finding_id": cadena("hallazgo"),
            "rule": cadena("hallazgo"),
            "location": cadena("codigo-fuente"),
            "line": anulable(entero("codigo-fuente")),
            "severity": cadena("hallazgo"),
            "priority": cadena("hallazgo"),
            "title": cadena("hallazgo"),
            "group": cadena("hallazgo", description="Causa común: un trabajo resuelve todas las acciones del grupo."),
            "treatment": cadena("hallazgo"),
            "due_days": anulable(entero("hallazgo"), description="Plazo sugerido en días según la prioridad."),
            "detected": anulable(cadena("operativo", format="date-time")),
            "due": anulable(cadena("operativo", format="date-time")),
            "due_state": anulable(cadena("operativo", enum=list(PLAZO_ESTADOS))),
            "resolved": anulable(cadena("operativo", format="date-time")),
        }, requeridas=("finding_id", "rule", "location", "line", "severity", "priority", "title", "group",
                       "treatment", "due_days")), description="Solo en el informe de remediación."),
    })
    # El informe ejecutivo y el de remediación no traen «findings» (el de remediación resume en «actions»).
    opcionales = {"summary", "fragmentos", "source_inventory", "openapi_document", "alcance_datos", "actions", "findings", "curls"}
    requeridas = tuple(nombre for nombre in propiedades if nombre not in opcionales)
    return objeto(propiedades, requeridas=requeridas)


def _paneles() -> dict:
    por_severidad = mapa(entero("hallazgo"), description="Cantidad de hallazgos por severidad; solo las que aparecen.")
    punto = objeto({"date": cadena("operativo"), "counts": por_severidad, "lanes": entero("operativo"),
                    "abiertos": entero("hallazgo", description="Abiertos al cierre del período (solo el panel).")},
                   requeridas=("date", "counts", "lanes"))
    evaluacion = _evaluacion_publica()
    return {
        ("GET", "/api/v3/overview"): {
            "entrada": entrada(consulta={"days": "operativo", "scope": "operativo"}),
            "salida": {"200": objeto({
                "series": lista(punto),
                "components_total": entero("operativo"),
                "repositories": lista(objeto({
                    "id": cadena("operativo"),
                    "name": cadena("codigo-fuente"),
                    "product": cadena("operativo"),
                    "component": cadena("operativo"),
                    "component_id": cadena("operativo"),
                    "branch": cadena("codigo-fuente", description="Rama productiva; vacía si no se declaró."),
                    "evidence": mapa(objeto({"date": cadena("operativo", format="date-time"), "run": cadena("operativo")}),
                                     description="Última evidencia por motor."),
                })),
                "findings_count": entero("hallazgo"),
                "critical": entero("hallazgo"),
                "high": entero("hallazgo"),
                "top": lista(_hallazgo(repo=cadena("codigo-fuente"), run=cadena("operativo"),
                                       date=anulable(cadena("operativo")))),
            })},
        },
        ("POST", "/api/v3/dashboard"): {
            "entrada": entrada(objeto({
                "scope": cadena("operativo", description="Vacío, «selected», «production», un producto o una colección."),
                "from": cadena("operativo", format="date"),
                "to": cadena("operativo", format="date"),
                "production": booleano("operativo"),
                "ids": lista(cadena("operativo"), description="Evaluaciones elegidas, con scope «selected»."),
            }, requeridas=())),
            "salida": {"200": objeto({
                "repos": entero("operativo"),
                "kev": entero("hallazgo"),
                "incomplete": entero("operativo"),
                "runs": entero("operativo"),
                "with_evidence": entero("operativo"),
                "counts": por_severidad,
                "latest": anulable(evaluacion),
                "total": entero("hallazgo"),
                "top": lista(_hallazgo(run=cadena("operativo"), source=cadena("codigo-fuente"),
                                       product=anulable(cadena("operativo")), branch=cadena("codigo-fuente"),
                                       date=anulable(cadena("operativo")))),
                "series": lista(punto),
                "recent": lista(evaluacion),
                "remediacion": _metricas(),
            })},
        },
        ("GET", "/api/avisos"): {
            "entrada": entrada(),
            "salida": {"200": objeto({"avisos": lista(_aviso(
                source_name=anulable(cadena("codigo-fuente")), branch=anulable(cadena("codigo-fuente")),
                repository_id=anulable(cadena("operativo"))), description="Hasta 50, los más recientes primero.")})},
        },
        ("POST", "/api/avisos/{evaluacion}/visto"): {"entrada": entrada(), "salida": {"200": _aviso()}},
        ("GET", "/api/settings/avisos"): {"entrada": entrada(), "salida": {"200": _avisos_ajustes()}},
        ("POST", "/api/settings/avisos"): {
            "entrada": entrada(objeto({"webhook": cadena(
                "credencial", maxLength=2048, description="URL HTTPS del webhook (suele llevar un token); vacía para quitarlo.")})),
            "salida": {"200": _avisos_ajustes(), "503": ERROR},
        },
        ("POST", "/api/evaluations/{evaluacion}/reports/{informe}/drafts"): {
            "entrada": entrada(), "salida": {"201": _version_informe(), "409": ERROR},
        },
        ("GET", "/api/reports"): {
            "entrada": entrada(consulta={"evaluation": "operativo", "state": "operativo"}),
            "salida": {"200": objeto({"reports": lista(_version_informe())})},
        },
        ("GET", "/api/evaluations/{evaluacion}/report-versions"): {
            "entrada": entrada(), "salida": {"200": objeto({"reports": lista(_version_informe())})},
        },
        ("GET", "/api/reports/{version}"): {"entrada": entrada(), "salida": {"200": _version_informe(True)}},
        ("GET", "/api/reports/{version}/{formato}"): {
            "entrada": entrada(),
            "salida": {"200": cadena("hallazgo", description="Documento HTML o PDF con el registro editorial; no es JSON.")},
        },
        ("POST", "/api/reports/{version}/{accion}"): {
            "entrada": entrada(objeto({
                "decision": cadena("operativo", enum=["aprobar", "rechazar"]),
                "justification": cadena("operativo", maxLength=2000,
                                        description="Obligatoria para rechazar (10+) y para aprobar un parcial (20+)."),
            }, requeridas=("decision",))),
            "salida": {"200": _version_informe(), "409": ERROR},
        },
        ("GET", "/api/evaluations/{evaluacion}/reports/{informe}"): {
            "entrada": entrada(consulta={"format": "operativo", "download": "operativo"}),
            "salida": {"200": _informe()},
        },
        ("GET", "/api/v3/findings-search"): {
            "entrada": entrada(consulta={
                "q": "hallazgo", "run": "operativo", "finding": "hallazgo", "offset": "operativo", "current": "operativo",
                "scope": "operativo", "from": "operativo", "to": "operativo", "production": "operativo", "ids": "operativo",
                "severity": "hallazgo", "priority": "hallazgo", "product": "operativo", "repo": "codigo-fuente",
                "engine": "operativo", "kev": "hallazgo", "group": "operativo"}),
            "salida": {"200": objeto({
                "items": lista(_hallazgo(
                    control=cadena("operativo"), run=cadena("operativo"), product=anulable(cadena("operativo")),
                    branch=cadena("codigo-fuente"), repository=cadena("codigo-fuente"),
                    repository_id=anulable(cadena("operativo")),
                    sources=lista(libre("hallazgo"), description="Motores que coincidieron, con «group=1»."),
                ), description="Hasta 30 por pedido; se pagina con «offset»."),
                "total": entero("operativo"),
            }, requeridas=("items", "total"))},
        },
        ("GET", "/api/v3/backlog"): {
            "entrada": entrada(),
            "salida": {"200": objeto({"items": lista(objeto({
                "capability": cadena("operativo"),
                "technology": cadena("operativo"),
                "evaluation_id": cadena("operativo"),
                "created": cadena("operativo", format="date-time"),
                "repository": anulable(cadena("codigo-fuente")),
                "branch": cadena("codigo-fuente"),
                "source_name": cadena("codigo-fuente"),
            }), description="Funciones sin herramienta, las últimas 500.")})},
        },
    }


# --------------------------------------------------------------------------- programaciones, catálogo y arquitectura

FRECUENCIAS = ["once", "daily", "weekly", "biweekly", "monthly"]


def _programaciones() -> dict:
    payload = objeto({
        "input_id": cadena("operativo"),
        "source_name": cadena("codigo-fuente"),
        "branch": cadena("codigo-fuente"),
        "repository_id": anulable(cadena("operativo")),
        "source_policy": cadena("configuracion", enum=["snapshot", "branch"]),
        "control_policy": cadena("configuracion", enum=["current", "pinned"]),
        "month_day": entero("operativo"),
        "priority": cadena("operativo", enum=PRIORIDADES),
        "defectdojo": booleano("configuracion"),
        "checks": lista(cadena("operativo")),
        "secret_alias": anulable(cadena("configuracion", description="Alias git* de la bóveda; nunca el valor.")),
        "profile_id": cadena("operativo"),
        "selection": mapa(anulable(booleano("configuracion"))),
        "pinned_variants": lista(libre("configuracion")),
        "commands": mapa(cadena("configuracion"), description="Comando fijado por motor, con «pinned»."),
        "images": mapa(cadena("configuracion"), description="Imagen fijada por motor, con «pinned»."),
    }, requeridas=("input_id", "source_name", "branch", "repository_id", "source_policy", "control_policy",
                   "month_day", "priority", "defectdojo", "checks"))
    identificacion = {
        "id": cadena("operativo", pattern="^ag-[a-f0-9]{20}$"),
        "version": entero("operativo", description="Versión que el cliente vio; evita pisar un cambio ajeno."),
    }
    return {
        ("GET", "/api/v3/schedules"): {
            "entrada": entrada(),
            "salida": {"200": objeto({"items": lista(objeto({
                "id": cadena("operativo"),
                "owner": cadena("personal"),
                "payload": payload,
                "cadence": cadena("operativo", enum=FRECUENCIAS),
                "anchor": cadena("operativo", format="date-time"),
                "due": cadena("operativo", format="date-time"),
                "state": cadena("operativo", enum=["active", "paused", "done"]),
                "version": entero("operativo"),
                "last_run": anulable(cadena("operativo")),
                "note": cadena("operativo"),
            }), description="Solo las programaciones del usuario de la sesión.")})},
        },
        ("POST", "/api/v3/schedules"): {
            "entrada": entrada(objeto({
                "due": cadena("operativo", format="date-time", description="Fecha futura con zona horaria."),
                "cadence": cadena("operativo", enum=FRECUENCIAS),
                "priority": cadena("operativo", enum=PRIORIDADES),
                "defectdojo": booleano("configuracion"),
                "id": identificacion["id"],
                "version": identificacion["version"],
                "scope": cadena("operativo", enum=["next", "series"], description="Con «id»: cambiar solo la próxima o la serie."),
                "input_id": cadena("operativo", pattern=ID_ENTRADA),
                "checks": lista(cadena("operativo")),
                "source_policy": cadena("configuracion", enum=["snapshot", "branch"]),
                "control_policy": cadena("configuracion", enum=["current", "pinned"]),
                "source_name": cadena("codigo-fuente", maxLength=160),
                "branch": cadena("codigo-fuente", maxLength=160),
                "repository_id": anulable(cadena("operativo", pattern=ID_CATALOGO)),
                "selection": mapa(anulable(booleano("configuracion"))),
                "profile_id": cadena("operativo"),
            }, requeridas=("due", "cadence"))),
            "salida": {"200": objeto({"id": cadena("operativo")})},
        },
        ("POST", "/api/v3/schedule-pause"): {
            "entrada": entrada(objeto(identificacion)),
            "salida": {"200": objeto({"paused": booleano("operativo")})},
        },
        ("POST", "/api/v3/schedule-resume"): {
            "entrada": entrada(objeto(identificacion)),
            "salida": {"200": objeto({"ok": booleano("operativo")})},
        },
        ("POST", "/api/v3/schedule-delete"): {
            "entrada": entrada(objeto(identificacion)),
            "salida": {"200": objeto({"ok": booleano("operativo")})},
        },
        ("POST", "/api/v3/repeat"): {
            "entrada": entrada(objeto({
                "id": cadena("operativo", pattern=ID_EVALUACION),
                "policy": cadena("configuracion", enum=["missing", "branch", "snapshot"]),
                "motor": cadena("operativo", description="Solo con «missing». Motor pendiente y sus dependencias. Si se omite, todos los pendientes."),
                "token": cadena("credencial", format="password", description="Token de lectura Git opcional, con «branch»."),
            }, requeridas=("id", "policy"))),
            "salida": {"200": objeto({"id": cadena("operativo")}, description="Con la política «missing»."),
                       "201": objeto({"id": cadena("operativo")}, description="Con «branch» o «snapshot».")},
        },
    }


def _pedido_bases() -> dict:
    return objeto({
        "id": cadena("operativo", pattern="^ba-[a-f0-9]{20}$"),
        "motor": cadena("operativo", enum=["trivy", "grype", "osv"]),
        "estado": cadena("operativo", enum=["en_cola", "en_curso", "lista", "fallida"]),
        "usuario": cadena("personal"),
        "pedido": cadena("operativo", format="date-time"),
    })


def _bases() -> dict:
    ultimo = anulable(objeto({**_pedido_bases()["properties"],
                              "fin": anulable(cadena("operativo", format="date-time")),
                              "nota": cadena("operativo")}))
    motor = objeto({"ultimo": ultimo, "actualizada": anulable(cadena("operativo", format="date-time"))})
    return objeto({
        "motores": objeto({m: motor for m in ("trivy", "grype", "osv")}),
        "en_curso": booleano("operativo"),
        "fecha_lote": anulable(cadena("operativo", format="date-time")),
        "lote_offline": _almacenamiento(con_lote=True)["properties"]["lote_offline"],
        "ejecutor": cadena("configuracion", enum=["kubernetes", "docker"]),
    })


def _nodo_catalogo() -> dict:
    return objeto({
        "id": cadena("operativo", pattern=ID_CATALOGO),
        "kind": cadena("operativo", enum=["institution", "product", "component", "repository"]),
        "parent_id": anulable(cadena("operativo")),
        "name": cadena("codigo-fuente", description="Nombre de la institución, producto, componente o repositorio."),
        "created": cadena("operativo", format="date-time"),
    })


def _elemento_arquitectura(requeridas=None, **extra) -> dict:
    return objeto({
        "id": cadena("operativo"),
        "estado": cadena("operativo", enum=["detectado", "inferido", "validado", "no_determinado"]),
        "origin": cadena("operativo", enum=["sae", "motor"]),
        "zone": cadena("operativo", maxLength=60, description="Zona de confianza."),
        "evidence": lista(cadena("hallazgo"), maxItems=20, description="Identificadores de evaluaciones o hallazgos."),
        "note": cadena("operativo", maxLength=300),
        "vigente": booleano("operativo"),
        **extra,
    }, requeridas=requeridas)


def _arquitectura(como_entrada: bool = False, **extra) -> dict:
    """Diagrama de arquitectura. Como entrada solo exigen lo básico: el servidor completa estado, origen y zona."""
    req_nodo = ("id", "name", "kind", "x", "y") if como_entrada else None
    req_relacion = ("id", "source", "target", "kind") if como_entrada else None
    nodo = _elemento_arquitectura(
        req_nodo,
        name=cadena("codigo-fuente", minLength=2, maxLength=120),
        kind=cadena("operativo", enum=["service", "api", "database", "external", "network", "control", "identity",
                                       "data", "boundary"]),
        x=numero("operativo", minimum=0, maximum=960),
        y=numero("operativo", minimum=0, maximum=560))
    relacion = _elemento_arquitectura(
        req_relacion,
        source=cadena("operativo"), target=cadena("operativo"),
        kind=cadena("operativo", enum=["consume", "expone", "almacena", "protege", "conecta"]))
    return objeto({
        "repository_id": cadena("operativo"),
        "revision": entero("operativo", description="0 si todavía no se guardó ninguna."),
        "sha256": anulable(cadena("operativo")),
        "nodes": lista(nodo, maxItems=100),
        "edges": lista(relacion, maxItems=200),
        "created": anulable(cadena("operativo", format="date-time")),
        "resumen": mapa(entero("operativo"), description="Cantidad de nodos por estado. Falta en la revisión 0."),
    }, requeridas=("revision", "nodes", "edges") if como_entrada else
        ("repository_id", "revision", "sha256", "nodes", "edges", "created"), **extra)


def _cambios_de_conciliacion() -> dict:
    return objeto({
        "revision": entero("operativo"),
        "agregados": entero("operativo"),
        "actualizados": entero("operativo"),
        "no_redetectados": entero("operativo"),
        "detectados": entero("operativo"),
        "nombres": objeto({
            "agregados": lista(cadena("codigo-fuente")),
            "actualizados": lista(cadena("codigo-fuente")),
            "no_redetectados": lista(cadena("codigo-fuente")),
        }),
    }, requeridas=("revision", "agregados", "actualizados", "no_redetectados", "detectados"))


def _catalogo() -> dict:
    nodo = _nodo_catalogo()
    arquitectura = _arquitectura()
    evaluacion_resumida = objeto({
        "id": cadena("operativo"),
        "created": cadena("operativo", format="date-time"),
        "branch": cadena("codigo-fuente"),
        "state": cadena("operativo", enum=ESTADOS),
        "motores": lista(cadena("operativo")),
    })
    return {
        ("GET", "/api/catalog"): {
            "entrada": entrada(),
            "salida": {"200": objeto({
                "nodes": lista(nodo),
                "collections": lista(objeto({
                    "id": cadena("operativo"),
                    "name": cadena("operativo"),
                    "repositories": lista(cadena("operativo"), description="Identificadores de repositorios."),
                })),
                "production_branches": mapa(cadena("codigo-fuente"), description="Repositorio y su rama productiva."),
            })},
        },
        ("POST", "/api/catalog"): {
            "entrada": entrada(objeto({
                "kind": cadena("operativo", enum=["institution", "product", "component", "repository"]),
                "name": cadena("codigo-fuente", minLength=2, maxLength=120),
                "parent_id": anulable(cadena("operativo", maxLength=64), description="Obligatorio salvo en la institución."),
            }, requeridas=("kind", "name"))),
            "salida": {"201": objeto({"node": nodo})},
        },
        ("POST", "/api/catalog/collections"): {
            "entrada": entrada(objeto({
                "name": cadena("operativo", minLength=2, maxLength=120),
                "component": cadena("operativo", description="Componente del catálogo donde se crean los repositorios."),
                "repositories": lista(cadena("codigo-fuente", minLength=2, maxLength=120), minItems=1, maxItems=250,
                                      description="Nombres de repositorios; se crean si no existen."),
            })),
            "salida": {"200": objeto({"id": cadena("operativo")})},
        },
        ("POST", "/api/v3/production-branch"): {
            "entrada": entrada(objeto({
                "repo": cadena("operativo", pattern=ID_CATALOGO),
                "branch": cadena("codigo-fuente", maxLength=160),
            })),
            "salida": {"200": objeto({"saved": booleano("operativo")})},
        },
        ("GET", "/api/v3/repositories/{repositorio}/{vista}"): {
            "entrada": entrada(consulta={"evaluation": "operativo"}),
            "salida": {"200": objeto({
                "repositorio": libre("operativo", description="Linaje del repositorio en el catálogo."),
                "rama_productiva": anulable(cadena("codigo-fuente")),
                "evaluacion": anulable(evaluacion_resumida),
                "evaluaciones": lista(evaluacion_resumida),
                "arquitectura": arquitectura,
                "cambios_detectados": anulable(_cambios_de_conciliacion()),
            }, description="Con la vista «architecture». La vista «diagrams» responde un fragmento HTML.")},
        },
        ("GET", "/api/architectures/{repositorio}"): {"entrada": entrada(), "salida": {"200": arquitectura}},
        ("POST", "/api/architectures/{repositorio}"): {
            "entrada": entrada(_arquitectura(como_entrada=True, additionalProperties=True)),
            "salida": {"200": arquitectura, "409": ERROR},
        },
        ("POST", "/api/architectures/{repositorio}/reconcile"): {
            "entrada": entrada(objeto({
                "evaluation_id": cadena("operativo", pattern=ID_EVALUACION),
                "preview": booleano("operativo", description="true: solo muestra los cambios, sin guardar."),
                "revision": anulable(entero("operativo"), description="Revisión esperada, para no pisar otro cambio."),
            }, requeridas=("evaluation_id",))),
            "salida": {"200": _cambios_de_conciliacion(), "409": ERROR},
        },
    }


# --------------------------------------------------------------------------- ajustes, integraciones y controles

ESTADOS_DAST = ["validado", "descartado", "no_probado", "inconcluso", "no_aplicable", "error_tecnico"]


def _almacenamiento(*, con_lote=False) -> dict:
    campos = {}
    if con_lote:
        campos["lote_offline"] = anulable(objeto({
            "fecha": cadena("operativo", format="date-time"),
            "edad_minutos": entero("operativo", minimum=0),
        }), description="Lote offline informado por el servidor. Sin fecha comprobable se devuelve null.")
    return objeto({
        **campos,
        "dias_retencion": entero("configuracion", minimum=1, maximum=365),
        "archivos": entero("operativo"),
        "bytes": entero("operativo"),
        "vencidas_archivos": entero("operativo"),
        "vencidas_bytes": entero("operativo"),
        "en_uso": entero("operativo", description="Fuentes que todavía usa alguna evaluación o programación."),
    })


def _inteligencia() -> dict:
    estado = anulable(objeto({
        "source": cadena("operativo"),
        "fetched": anulable(cadena("operativo", format="date-time")),
        "ok": entero("operativo", description="1 si la última actualización funcionó, 0 si no."),
        "detail": cadena("operativo"),
        "items": entero("operativo"),
    }), description="Última actualización; null si nunca se intentó.")
    return objeto({
        "enabled": booleano("configuracion"),
        "kev": estado,
        "epss": estado,
        "umbral_epss": numero("configuracion"),
        "fuentes": objeto({"kev": cadena("configuracion"), "epss": cadena("configuracion")}),
    })


def _defectdojo() -> dict:
    from . import defectdojo
    return objeto({
        "url": cadena("configuracion", description="URL HTTPS de DefectDojo; vacía si no se configuró."),
        "product_type": cadena("configuracion"),
        "mode": cadena("configuracion", enum=list(defectdojo.MODES)),
        "verify_tls": entero("configuracion", description="Siempre 1: la verificación TLS es obligatoria."),
        "updated": cadena("operativo", format="date-time", description="Solo existe si alguien guardó la configuración."),
        "updated_by": cadena("personal", description="Solo existe si alguien guardó la configuración."),
        "token_configurado": booleano("configuracion", description="Hay un token cargado; su valor nunca se devuelve."),
        "listo": booleano("operativo"),
    }, requeridas=("url", "product_type", "mode", "verify_tls", "token_configurado", "listo"))


def _resultado_dast() -> dict:
    conteo = mapa(entero("hallazgo"), description="Cantidad de resultados por estado.")
    cobertura = objeto({
        "con_veredicto": entero("hallazgo"),
        "aplicables": entero("hallazgo"),
        "pendientes": entero("hallazgo"),
    })
    return {"conteo": conteo, "cobertura": cobertura}


def _dast() -> dict:
    piezas = _resultado_dast()
    resumen_dast = objeto({"evaluation_id": cadena("operativo"), "total": entero("hallazgo"),
                           "resumen": piezas["conteo"], "cobertura": piezas["cobertura"]})
    consulta = objeto({
        "evaluation_id": cadena("operativo"),
        "resultados": lista(objeto({
            "hallazgo": cadena("hallazgo", description="Identificador del hallazgo validado; puede terminar en «#variante»."),
            "estado": cadena("hallazgo", enum=ESTADOS_DAST),
            "motivo": cadena("hallazgo"),
            "metodo": cadena("operativo"),
            "ruta": cadena("codigo-fuente", description="Ruta HTTP probada."),
            "estado_http": anulable(entero("hallazgo")),
            "fragmento": cadena("hallazgo", description="Fragmento de la evidencia HTTP, hasta 300 caracteres."),
            "imagen": cadena("configuracion"),
            "commit_sha": cadena("codigo-fuente"),
            "registrado_en": cadena("operativo", format="date-time"),
            "archivo": cadena("codigo-fuente"),
            "linea": anulable(entero("codigo-fuente")),
            "regla": cadena("hallazgo"),
        })),
        "total": entero("hallazgo"),
        "resumen": piezas["conteo"],
        "cobertura": piezas["cobertura"],
        "historial": lista(objeto({
            "registrado_en": cadena("operativo", format="date-time"),
            "origen": cadena("operativo", enum=["api", "motor"]),
            "actor": anulable(cadena("personal"), description="Quien importó los resultados; null si los trajo el motor."),
            "sha256": cadena("operativo"),
            "resumen": piezas["conteo"],
            "total": entero("hallazgo"),
            "cobertura": piezas["cobertura"],
        }), description="Los últimos 10 envíos."),
    })
    return {
        ("GET", "/api/evaluations/{evaluacion}/dast"): {"entrada": entrada(), "salida": {"200": consulta}},
        ("POST", "/api/evaluations/{evaluacion}/dast"): {
            "entrada": entrada(objeto({
                "resultados": lista(objeto({
                    "hallazgo": cadena("hallazgo", maxLength=200),
                    "estado": cadena("hallazgo", enum=ESTADOS_DAST),
                    "motivo": cadena("hallazgo", description="Obligatorio con inconcluso, no_aplicable o error_tecnico."),
                    "peticion": objeto({"metodo": cadena("operativo", maxLength=10),
                                        "ruta": cadena("codigo-fuente", maxLength=500)}, requeridas=()),
                    "evidencia": objeto({"estado_http": entero("hallazgo", minimum=100, maximum=599),
                                         "fragmento": cadena("hallazgo", maxLength=300)}, requeridas=()),
                    "imagen": cadena("configuracion", maxLength=200),
                    "commit": cadena("codigo-fuente", maxLength=64),
                    "archivo": cadena("codigo-fuente", maxLength=500),
                    "linea": entero("codigo-fuente", minimum=1),
                }, requeridas=("hallazgo", "estado")), maxItems=200),
                "imagen": cadena("configuracion", maxLength=200),
                "commit": cadena("codigo-fuente", maxLength=64),
            }, requeridas=("resultados",), additionalProperties=True,
                description="El actor y el origen no se leen del cuerpo: los fija el servidor.")),
            "salida": {"200": resumen_dast},
        },
    }


def _controles() -> dict:
    control = objeto({
        "technologies": lista(cadena("operativo")),
        "kind": cadena("operativo", enum=["inventario", "hallazgos"]),
        "id": cadena("operativo"),
        "label": cadena("operativo"),
        "motor": cadena("operativo"),
        "group": cadena("operativo"),
        "applicability": cadena("operativo"),
        "description": cadena("operativo"),
        "default": booleano("configuracion", description="Viene elegido por defecto."),
        "command": cadena("configuracion", description="Comando efectivo del lanzador, con el ajuste guardado."),
        "base": cadena("configuracion", description="Comando sin ajustes."),
        "hint": cadena("operativo"),
    })
    receta = objeto({
        "checks": lista(cadena("operativo")),
        "variants": mapa(cadena("configuracion"), description="Combinación de controles y comando resultante."),
        "frameworks": mapa(cadena("operativo"), description="Solo checkov."),
        "details": objeto({
            "command": cadena("configuracion"),
            "image": cadena("configuracion"),
            "uid": entero("configuracion"),
            "gid": entero("configuracion"),
            "service_account": cadena("configuracion"),
            "service_account_token": booleano("configuracion", description="El Job monta el token de su cuenta de servicio."),
            "namespace": cadena("configuracion"),
            "resources": libre("configuracion", description="Pedidos y límites de CPU, memoria y almacenamiento."),
            "job_deadline_seconds": entero("configuracion"),
            "mounts": lista(objeto({"path": cadena("codigo-fuente"), "read_only": booleano("configuracion")})),
        }),
        "output": cadena("operativo"),
        "inner": lista(cadena("configuracion")),
    }, requeridas=("checks", "variants", "details", "output", "inner"))
    descriptor = objeto({
        "command": cadena("configuracion"),
        "base": cadena("configuracion"),
        "hint": cadena("operativo"),
    })
    variante = objeto({
        "id": cadena("operativo"),
        "template": cadena("operativo"),
        "name": cadena("operativo"),
        "motor": cadena("operativo"),
        "parameter": cadena("configuracion"),
        "included": booleano("configuracion"),
        "blocking": booleano("configuracion"),
        "active": booleano("configuracion"),
        "predefined": booleano("operativo"),
        "creator": anulable(cadena("personal")),
        "created": anulable(cadena("operativo", format="date-time")),
        "command": cadena("configuracion"),
        "options": lista(cualquiera("configuracion"), description="[parámetro, valores admitidos]."),
    })
    plantilla = cadena("operativo", description="Identificador de un control (clave de engines.CHECKS).")
    estado_regla = cadena("configuracion", enum=["bloqueante", "informativa", "deshabilitada"])
    severidad_regla = cadena("configuracion", enum=["critica", "alta", "media", "baja"])
    override = objeto({"estado": estado_regla, "severidad": anulable(severidad_regla)})
    regla_catalogo = objeto({
        "id": cadena("operativo"), "mensaje": cadena("operativo"), "motor": cadena("operativo", enum=["semgrep", "opengrep"]),
        "fuente": cadena("operativo"), "lenguaje": lista(cadena("operativo")),
        "owasp": lista(cadena("operativo")), "owasp_llm": lista(cadena("operativo")), "cwe": lista(cadena("operativo")),
        "severidad_original": anulable(cadena("operativo")), "confianza": anulable(cadena("operativo")),
        "taint": booleano("operativo"), "estado_defecto": anulable(estado_regla),
        "omega_severidad": anulable(severidad_regla), "ruidosa": booleano("operativo"),
        "estado_efectivo": anulable(estado_regla, description="null: regla heredada sin override, se comporta como hoy."),
        "heredada": booleano("operativo"), "severidad_efectiva": anulable(severidad_regla),
        "override": anulable(override),
    })
    return {
        ("GET", "/api/v3/controls"): {
            "entrada": entrada(consulta={"product": "operativo"}),
            "salida": {"200": objeto({
                "controls": lista(control),
                "recipes": mapa(receta, description="Receta por motor habilitado."),
                "pending_images": lista(cadena("operativo"), description="Controles cuyo motor todavía no tiene imagen."),
            })},
        },
        ("POST", "/api/v3/controls"): {
            "entrada": entrada(objeto({
                "defaults": lista(cadena("operativo")),
                "product": anulable(cadena("operativo"), description="Producto al que aplican los valores; null para todos."),
            }, requeridas=("defaults",))),
            "salida": {"200": objeto({"controls": lista(control)})},
        },
        ("POST", "/api/v3/controls/{control}/test"): {
            "entrada": entrada(objeto({"command": cadena("configuracion", maxLength=2048)})),
            "salida": {"201": objeto({"id": cadena("operativo", description="Evaluación de prueba.")})},
        },
        ("POST", "/api/v3/controls/{control}/command"): {
            "entrada": entrada(objeto({
                "command": cadena("configuracion", maxLength=2048),
                "previous": cadena("configuracion", description="Comando que el cliente vio; evita pisar un cambio ajeno."),
            })),
            "salida": {"200": descriptor, "409": ERROR},
        },
        ("GET", "/api/controles/reglas"): {
            "entrada": entrada(consulta={"motor": "operativo", "lenguaje": "operativo", "owasp": "operativo",
                                         "estado": "operativo", "q": "operativo", "limit": "operativo",
                                         "offset": "operativo"}),
            "salida": {"200": objeto({
                "total": entero("operativo", description="Reglas que cumplen los filtros, antes de paginar."),
                "limit": entero("operativo"),
                "offset": entero("operativo"),
                "contadores": objeto({"bloqueante": entero("operativo"), "informativa": entero("operativo"),
                                      "deshabilitada": entero("operativo"), "heredada": entero("operativo")},
                                     description="Reglas filtradas por estado efectivo; heredada = sin estado, como hoy."),
                "reglas": lista(regla_catalogo),
                "categorias": lista(objeto({
                    "codigo": cadena("operativo"), "nombre": anulable(cadena("operativo")),
                    "reglas": entero("operativo"), "override": anulable(override),
                })),
            }), "400": ERROR},
        },
        ("PATCH", "/api/controles/reglas"): {
            "entrada": entrada(objeto({
                "ambito": cadena("operativo", enum=["regla", "categoria"]),
                "clave": cadena("operativo", description="Id de la regla o código OWASP de la categoría."),
                "estado": anulable(estado_regla, description="null quita el override."),
                "severidad": anulable(severidad_regla),
            }, requeridas=("ambito", "clave", "estado"))),
            "salida": {"200": objeto({"ambito": cadena("operativo"), "clave": cadena("operativo"),
                                      "antes": cadena("operativo"), "despues": cadena("operativo")}), "400": ERROR},
        },
        ("GET", "/api/v3/variants"): {
            "entrada": entrada(),
            "salida": {"200": objeto({
                "variants": lista(variante),
                "profiles": lista(objeto({
                    "id": cadena("operativo"),
                    "name": cadena("operativo"),
                    "description": cadena("operativo"),
                    "selection": mapa(anulable(booleano("configuracion"))),
                })),
            })},
        },
        ("POST", "/api/v3/variant-preview"): {
            "entrada": entrada(objeto({
                "template": plantilla,
                "parameter": cadena("configuracion"),
            }, requeridas=("template",))),
            "salida": {"200": objeto({"command": cadena("configuracion")})},
        },
        ("POST", "/api/v3/variants"): {
            "entrada": entrada(objeto({
                "id": cadena("operativo"),
                "template": plantilla,
                "name": cadena("operativo", maxLength=100),
                "parameter": cadena("configuracion"),
                "included": booleano("configuracion"),
                "blocking": booleano("configuracion"),
                "active": booleano("configuracion"),
            }, requeridas=("template",))),
            "salida": {"201": objeto({"id": cadena("operativo")})},
        },
        ("POST", "/api/v3/profiles"): {
            "entrada": entrada(objeto({
                "id": cadena("operativo"),
                "name": cadena("operativo", maxLength=100),
                "description": cadena("operativo", maxLength=500),
                "selection": mapa(anulable(booleano("configuracion")), minProperties=1, maxProperties=128),
                "delete": booleano("operativo", description="true borra el perfil «id»."),
            }, requeridas=())),
            "salida": {"201": objeto({"id": cadena("operativo")})},
        },
    }


def _ajustes() -> dict:
    dojo = _defectdojo()
    inteligencia = _inteligencia()
    return {
        **_dast(),
        **_controles(),
        ("GET", "/api/settings/defectdojo"): {"entrada": entrada(), "salida": {"200": dojo}},
        ("POST", "/api/settings/defectdojo"): {
            "entrada": entrada(objeto({
                "mode": cadena("configuracion", enum=["desactivado", "supervisado", "automatico"]),
                "url": cadena("configuracion", description="HTTPS, sin credenciales; vacía para desconfigurar."),
                "product_type": cadena("configuracion", maxLength=100),
                "verify_tls": booleano("configuracion", description="Solo se admite true."),
            }, requeridas=("mode",))),
            "salida": {"200": dojo},
        },
        ("GET", "/api/boveda"): {
            "entrada": entrada(consulta={"source_type": "operativo"}),
            "salida": {"200": objeto({"env": cadena("configuracion"), "secretos": lista(_secreto_boveda())}), "503": ERROR},
        },
        ("POST", "/api/boveda"): {
            "entrada": entrada(objeto({
                "alias": cadena("configuracion", pattern="^[a-z0-9][a-z0-9._-]{1,62}$"),
                "kind": cadena("configuracion", enum=["git_token", "ssh_key", "basic_auth", "header_token", "api_key", "generic"]),
                "value": cadena("credencial", format="password", description="Solo de escritura: se cifra y no vuelve."),
                "source_match": cadena("configuracion", enum=["git*", "curl", "*"]),
            }, requeridas=("alias", "kind", "value"))),
            "salida": {"200": _secreto_boveda(), "503": ERROR},
        },
        ("POST", "/api/boveda/{alias}/{valor}"): {
            "entrada": entrada(objeto({
                "target": cadena("codigo-fuente", description="probar git_token: URL https del repositorio."),
                "confirm": cadena("operativo", description="borrar: el alias, para confirmar."),
            })),
            "salida": {"200": objeto({
                **_secreto_boveda()["properties"], "borrado": booleano("operativo")}), "404": ERROR, "503": ERROR},
        },
        ("POST", "/api/opa/simular"): {
            "entrada": entrada(objeto({
                "url": cadena("configuracion", maxLength=2048),
                "headers": lista(objeto({"name": cadena("configuracion"), "value": cadena("credencial")}, requeridas=("name",)),
                                 description="Solo importa si el valor va redactado (${...}); no se guarda ni se envía."),
                "timeout_s": numero("configuracion"),
            }, requeridas=("url",))),
            "salida": {"200": objeto({
                "input": objeto({
                    "kind": cadena("operativo", enum=["probe"]), "url": cadena("configuracion"), "host": cadena("configuracion"),
                    "resolved_ips": lista(cadena("configuracion")), "allowlist": lista(cadena("configuracion")),
                    "internal_hosts": lista(cadena("configuracion")),
                    "timeout_s": numero("configuracion"),
                    "headers": lista(objeto({"name": cadena("configuracion"), "redacted": booleano("operativo")})),
                }),
                "exit_code": entero("operativo", enum=[0, 1, 2]),
                "deny": lista(cadena("operativo")),
            })},
        },
        ("GET", "/api/admin/promocion"): {
            "entrada": entrada(),
            "salida": {"200": objeto({
                "configurada": booleano("configuracion"), "repo": cadena("configuracion"),
                "desde": cadena("configuracion"), "hacia": cadena("configuracion"),
                "prs": lista(PR_PROMOCION),
            }), "503": ERROR},
        },
        ("POST", "/api/admin/promocion"): {
            "entrada": entrada(),
            "salida": {"200": objeto({"creado": booleano("operativo"), "pr": PR_PROMOCION}), "503": ERROR},
        },
        ("GET", "/api/admin/imagenes"): {
            "entrada": entrada(),
            "salida": {"200": objeto({
                "entorno": cadena("configuracion"), "release": cadena("publico"),
                "cosign_verificado_en": anulable(cadena("operativo")),
                "images": lista(objeto({"motor": cadena("operativo"), "image": cadena("configuracion"),
                                        "cosign": cadena("operativo", enum=["verificada", "firma_invalida", "sin_verificar"])})),
            })},
        },
        ("GET", "/api/evaluations/{evaluacion}/defectdojo"): {
            "entrada": entrada(),
            "salida": {"200": objeto({
                "sends": lista(objeto({
                    "id": entero("operativo"),
                    "evaluation_id": cadena("operativo"),
                    "state": cadena("operativo", enum=["enviado", "error"]),
                    "findings": entero("hallazgo"),
                    "detail": cadena("operativo"),
                    "requested_by": cadena("personal"),
                    "created": cadena("operativo", format="date-time"),
                    "test_id": anulable(entero("operativo")),
                }), description="Los últimos 100 envíos de la evaluación."),
                "faltantes": lista(cadena("operativo"), description="Datos que faltan para poder enviar."),
            })},
        },
        ("POST", "/api/evaluations/{evaluacion}/defectdojo"): {
            "entrada": entrada(),
            "salida": {
                "200": objeto({
                    "state": cadena("operativo", enum=["enviado", "error"]),
                    "findings": entero("hallazgo"),
                    "detail": cadena("operativo"),
                    "test_id": anulable(entero("operativo")),
                }),
                "409": ERROR,
            },
        },
        ("GET", "/api/evaluations/{evaluacion}/defectdojo/resumen"): {
            "entrada": entrada(),
            "salida": {"200": objeto({
                "destino": cadena("configuracion"),
                "modo": cadena("configuracion"),
                "tipo_producto": cadena("configuracion"),
                "producto": cadena("operativo"),
                "engagement": cadena("operativo"),
                "test": cadena("operativo"),
                "rama": cadena("codigo-fuente"),
                "commit": cadena("codigo-fuente"),
                "url_repositorio": cadena("codigo-fuente"),
                "version": cadena("codigo-fuente"),
                "build_id": cadena("operativo"),
                "fecha_escaneo": cadena("operativo"),
                "ambiente": cadena("configuracion"),
                "detectado_por": cadena("operativo"),
                "hallazgos": entero("hallazgo"),
                "severidad_minima": cadena("configuracion"),
                "cerrar_anteriores": booleano("configuracion"),
                "faltantes": lista(cadena("operativo")),
            }), "409": ERROR},
        },
        ("GET", "/api/settings/almacenamiento"): {"entrada": entrada(), "salida": {"200": _almacenamiento(con_lote=True)}},
        ("POST", "/api/settings/almacenamiento"): {
            "entrada": entrada(objeto({"dias": entero("configuracion", minimum=1, maximum=365)})),
            "salida": {"200": _almacenamiento()},
        },
        ("POST", "/api/settings/almacenamiento/limpiar"): {
            "entrada": entrada(objeto({
                "ejecutar": booleano("operativo", description="true borra; si falta, solo simula."),
            }, requeridas=())),
            "salida": {"200": objeto({
                "ejecutado": booleano("operativo"),
                "borrados": entero("operativo"),
                "reporte": _almacenamiento(),
            })},
        },
        ("GET", "/api/settings/inteligencia"): {"entrada": entrada(), "salida": {"200": inteligencia}},
        ("POST", "/api/settings/inteligencia"): {
            "entrada": entrada(objeto({"enabled": booleano("configuracion")})),
            "salida": {"200": inteligencia},
        },
        ("POST", "/api/settings/inteligencia/refresh"): {"entrada": entrada(), "salida": {"200": inteligencia}},
        ("GET", "/api/settings/bases"): {"entrada": entrada(), "salida": {"200": _bases()}},
        ("POST", "/api/settings/bases/actualizar"): {
            "entrada": entrada(objeto({"motor": cadena("configuracion", enum=["trivy", "grype", "osv"])})),
            "salida": {"202": _pedido_bases()},
        },
        ("GET", "/api/v3/git-providers"): {
            "entrada": entrada(),
            "salida": {"200": objeto({
                "providers": lista(cadena("configuracion", enum=["git", "github", "gitlab", "bitbucket", "azure-devops-git"])),
                "hosts": mapa(cadena("configuracion"), description="Proveedor y su dominio."),
            })},
        },
        ("POST", "/api/v3/git-providers"): {
            "entrada": entrada(objeto({"providers": lista(cadena("configuracion", enum=["git", "github", "gitlab", "bitbucket", "azure-devops-git"]))})),
            "salida": {"200": objeto({"providers": lista(cadena("configuracion", enum=["git", "github", "gitlab", "bitbucket", "azure-devops-git"]))})},
        },
    }


# --------------------------------------------------------------------------- diagnóstico y rutas internas

def _diagnostico() -> dict:
    return {
        ("GET", "/api/version"): {
            "entrada": entrada(),
            "salida": {"200": objeto({
                "product": cadena("publico", enum=["OMEGA"]),
                "major": entero("publico"),
                "release": cadena("publico"),
                "entorno": cadena("publico", description="prod o desa: rama Git y ruta de la consola."),
                "gitops": anulable(objeto({"revision": cadena("publico"), "sync": cadena("publico"), "health": cadena("publico")})),
                "ui": cadena("publico"),
                "engines": lista(cadena("publico"), description="Motores habilitados."),
                "trivy_snapshot": anulable(cadena("publico"), description="Fecha del lock de imagen de Trivy, independiente del lote local de bases."),
            })},
        },
        ("GET", "/internal/artifact/{evaluacion}/{motor}"): {
            "entrada": entrada(),
            "salida": {
                "200": libre("hallazgo", description="SBOM (cdxgen) o SARIF (semgrep) de la misma evaluación."),
                "409": ERROR,
            },
        },
        ("POST", "/internal/curls/{evaluacion}"): {
            "entrada": entrada(),
            "salida": {"200": objeto({"pruebas": entero("operativo"), "cumplen": entero("operativo"),
                                      "no_cumplen": entero("operativo"), "errores": entero("operativo")}),
                       "409": ERROR},
        },
        ("POST", "/internal/result/{evaluacion}/{motor}"): {
            # El cuerpo es el JSON crudo del motor, sin forma fija: se publica como binario (openapi.CUERPOS_BINARIOS).
            "entrada": entrada(),
            "salida": {"200": objeto({"sha256": cadena("operativo", pattern="^[a-f0-9]{64}$")})},
        },
    }


_PERSONAL_SERVICIO = ("Puede traer parte de lo que respondió el servicio probado (hasta 500 caracteres, ya con los secretos "
                      "tapados) y, por lo tanto, datos personales de ese servicio.")


def _resultado_evaluacion(paso_resultado: bool = False) -> dict:
    """Fila de `curl_resultados` tal como la devuelve la API: todo ya tapado, sin el SVG ni valores `credencial`."""
    campos = {"prueba_id": cadena("operativo"), "paso": cadena("operativo"), "revision": entero("operativo"),
              "objeto": cadena("operativo"), "nombre": cadena("configuracion"),
              "veredicto": cadena("operativo", enum=["cumple", "no_cumple", "error"]),
              "motivo": cadena("hallazgo"), "asercion": cadena("hallazgo"),
              "esperado": cadena("personal", description=_PERSONAL_SERVICIO),
              "obtenido": cadena("personal", description=_PERSONAL_SERVICIO), "inicio": cadena("operativo"), "duracion_ms": entero("operativo"),
              "captura_hash": cadena("operativo"),
              "severidad": cadena("operativo", enum=["critica", "alta", "media", "baja", "informativa"]),
              "bloqueante": booleano("operativo", description="Si no cumple, el gate OPA rechaza la evaluación."),
              "error_cuenta": booleano("operativo", description="Un error de conexión, de tiempo o de TLS cuenta como incumplimiento.")}
    if paso_resultado:
        campos["pasos"] = lista(_resultado_evaluacion())
    return objeto(campos)


def _curls() -> dict:
    """Pruebas curl ad hoc (docs/curls-adhoc-diseno.md, sección 9.3). Todo lo que sale ya está tapado."""
    pedido = objeto({
        "metodo": cadena("configuracion"), "url": cadena("configuracion"),
        "cabeceras": lista(lista(cadena("configuracion")), description="Pares [nombre, valor] con los secretos tapados."),
        "cuerpo": anulable(objeto({"tipo": cadena("configuracion"), "texto": cadena("configuracion")})),
    })
    analisis = objeto({
        "pedidos": lista(pedido),
        "curl_tapado": cadena("configuracion", description="Curl equivalente sin secretos en claro; vacío si no aplica."),
        "secretos_a_cargar": lista(objeto({"nombre": cadena("operativo"), "origen": cadena("operativo")})),
        "advertencias": lista(objeto({"opcion": cadena("operativo"), "mensaje": cadena("operativo")})),
        "error": anulable(objeto({"mensaje": cadena("operativo"), "opcion": cadena("operativo"),
                                  "posicion": entero("operativo")})),
    })

    def paso(texto: str) -> dict:
        return objeto({
            "id": cadena("operativo"), "curl": cadena(texto, maxLength=16384),
            "extraer": lista(libre("configuracion")), "criterio": libre("configuracion"),
            "continuar_si_falla": cadena("configuracion", enum=["omitir", "continuar", "abortar"]),
            "limpieza": booleano("configuracion"),
        }, requeridas=("id", "curl"))

    def prueba(texto: str) -> dict:
        return objeto({
            "version": entero("configuracion"), "nombre": cadena("configuracion", maxLength=120),
            "descripcion": cadena("configuracion", maxLength=1000),
            "hosts_permitidos": lista(cadena("configuracion")),
            "permitir_tls_inseguro": booleano("configuracion"),
            "severidad": cadena("operativo", enum=["critica", "alta", "media", "baja", "info"],
                                description="Severidad del hallazgo si no cumple (por defecto media)."),
            "bloqueante": booleano("operativo", description="Si no cumple, el gate OPA rechaza la evaluación (por defecto no)."),
            "error_cuenta_incumplimiento": booleano(
                "operativo", description="Un error de conexión, de tiempo o de TLS cuenta como incumplimiento; si no, la "
                                         "prueba queda «no ejecutada» como dato informativo (por defecto no)."),
            "variables": mapa(cadena("configuracion")),
            "catalogo": lista(cadena("configuracion"), description="Variables cuyo valor sale del catálogo del repositorio."),
            "pasos": lista(paso(texto)),
        }, requeridas=("version", "nombre", "hosts_permitidos", "pasos"))

    guardada = objeto({
        "id": cadena("operativo"), "objeto": cadena("operativo"), "revision": entero("operativo"),
        "creada": cadena("operativo", format="date-time"), "creada_por": cadena("personal"),
        "prueba": prueba("configuracion"),
        "secretos_requeridos": lista(cadena("operativo"), description="Secretos ${SECRETO:...} que usa la prueba."),
    })
    resultado = objeto({
        "estado": cadena("operativo", enum=["cumplida", "incumplida", "error", "no_ejecutada"]),
        "pasos": lista(objeto({
            "id": cadena("operativo"), "estado": cadena("operativo"), "motivo": cadena("hallazgo"),
            "error_tipo": cadena("operativo", description="Código del error de conexión, si lo hubo."),
            "error_contado": booleano("operativo", description="El error se contó como incumplimiento."),
            "http_estado": anulable(entero("operativo")), "duracion_ms": entero("operativo"),
            "aserciones": anulable(libre("hallazgo")), "extraidas": lista(cadena("operativo")),
            "advertencias": lista(cadena("operativo")), "evidencia": anulable(libre("hallazgo")),
        })),
        "advertencias": lista(cadena("operativo")),
        "resultado": entero("operativo", description="1 si la prueba se cumplió; 0 si no, falló o no se ejecutó."),
        "captura_hash": cadena("operativo"),
    })
    ajustes = objeto({"hosts_permitidos": lista(cadena("configuracion")),
                      "secretos": lista(cadena("configuracion"), description="Alias de la bóveda de uso curl (sin valores).")})
    ajustes_entrada = objeto({"hosts_permitidos": lista(cadena("configuracion")),
                              "confirmar_hosts_nuevos": lista(cadena("configuracion"))})
    sistema_ver = objeto({"sistema": lista(objeto({
        "nombre": cadena("configuracion"), "origen": cadena("configuracion"),
        "valor": anulable(cadena("configuracion"), description="Valor de ejemplo del último escaneo; nunca el de un secreto."),
        "estado": cadena("configuracion", enum=["efectivo", "por_repositorio", "al_evaluar", "secreto"])}),
        description="Variables que completa OMEGA, de solo lectura."),
        "repositorios": lista(objeto({"id": cadena("configuracion"), "nombre": cadena("configuracion"),
                                      **{k: cadena("configuracion") for k in (
                                          "url", "ruta", "rama", "commit", "lenguaje", "lenguaje_sonar", "evaluacion", "fecha")}}),
                              description="Repositorios bajo el nodo con los datos de su último escaneo.")})
    ok = objeto({"ok": booleano("operativo")})
    base = "/api/objetos/{repositorio}/curls"
    return {
        ("POST", "/api/curls/analizar"): {
            "entrada": entrada(objeto({"texto": cadena("credencial", maxLength=16384),
                                       "permitir_tls_inseguro": booleano("configuracion")}, requeridas=("texto",))),
            "salida": {"200": analisis},
        },
        ("GET", "/api/curls/ajustes"): {"entrada": entrada(), "salida": {"200": ajustes}},
        ("POST", "/api/curls/ajustes"): {"entrada": entrada(ajustes_entrada), "salida": {"200": ajustes}},
        ("GET", base): {"entrada": entrada(), "salida": {"200": objeto({"pruebas": lista(guardada)})}},
        ("POST", base): {"entrada": entrada(objeto({"prueba": prueba("credencial")})),
                         "salida": {"201": objeto({**guardada["properties"], "aviso": cadena(
                             "operativo", description="Solo con la primera prueba de la instalación: qué red necesita.")},
                             requeridas=tuple(guardada["properties"]))}},
        ("GET", base + "/{prueba}"): {"entrada": entrada(), "salida": {"200": guardada}},
        ("POST", base + "/{prueba}"): {"entrada": entrada(objeto({"prueba": prueba("credencial")})),
                                       "salida": {"200": guardada}},
        ("POST", base + "/{prueba}/borrar"): {"entrada": entrada(), "salida": {"200": ok}},
        ("POST", base + "/{prueba}/ejecutar"): {"entrada": entrada(objeto({
            "variables": mapa(cadena("configuracion")),
            "repositorio": cadena("operativo", description="Repositorio contra el que corre si la prueba es de un nodo superior.")})),
            "salida": {"200": resultado}},
        ("GET", "/api/evaluations/{evaluacion}/curls"): {"entrada": entrada(), "salida": {"200": objeto({
            "resultados": lista(_resultado_evaluacion(paso_resultado=True))})}},
        ("GET", "/api/curls"): {"entrada": entrada(), "salida": {"200": objeto({
            "pruebas": lista(guardada), "variables_catalogo": lista(cadena("configuracion")),
            "avisos_migracion": lista(cadena("configuracion"), description=(
                "Variables manuales por nodo que la migración no pudo escribir sola en una prueba, o que nadie usaba."))})}},
        ("GET", "/api/objetos/{repositorio}/curls-sistema"): {"entrada": entrada(), "salida": {"200": sistema_ver}},
        ("GET", "/api/curls/plantillas"): {"entrada": entrada(), "salida": {"200": objeto({"plantillas": lista(objeto({
            "id": cadena("configuracion"), "nombre": cadena("configuracion"), "marcador": cadena("configuracion"),
            "pruebas": lista(objeto({"nombre": cadena("configuracion"), "descripcion": cadena("configuracion"),
                                     "severidad": cadena("configuracion"), "pasos": entero("configuracion"),
                                     "prueba": prueba("configuracion")}))}))})}},
        ("POST", "/api/objetos/{repositorio}/curls-plantilla"): {"entrada": entrada(objeto({
            "plantilla": cadena("configuracion"), "host": cadena("configuracion"),
            "nombres": lista(cadena("configuracion")), "confirmar_hosts_nuevos": lista(cadena("configuracion"))},
            requeridas=("plantilla", "host"))), "salida": {"200": objeto({
                "creadas": entero("operativo"), "salteadas": entero("operativo"), "ids": lista(cadena("operativo")),
                "aviso": cadena("operativo")}, requeridas=("creadas", "salteadas", "ids"))}},
    }


def _tabla() -> dict:
    sesion = _sesion_actual()
    return {
        **_sesion_y_acceso(sesion),
        **_evaluaciones(),
        **_paneles(),
        **_programaciones(),
        **_catalogo(),
        **_ajustes(),
        **_diagnostico(),
        **_curls(),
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
    ("GET", "/internal/input/{evaluacion}"): "Entrega el ZIP de la fuente (application/zip) al Job; no hay cuerpo JSON "
                                             "que describir. Los errores usan el esquema genérico.",
    ("GET", "/api/evaluations/{evaluacion}/curls/{prueba}/captura.svg"):
        "Entrega la captura de la prueba como image/svg+xml (ya tapada, solo etiquetas de la lista blanca, con CSP de "
        "archivo y nosniff); no hay cuerpo JSON que describir. Los errores usan el esquema genérico. Clasificación: "
        "personal (posible): el SVG lleva hasta 16 KiB de cuerpo y cabeceras de la respuesta del servicio probado por paso "
        "(con los secretos tapados), que pueden incluir datos personales de ese servicio.",
    ("GET", "/api/oidc/login"): "Redirige (302) a Entra ID, o muestra una página HTML de error; no devuelve JSON.",
    ("GET", "/api/oidc/callback"): "Regreso desde Entra ID: redirige (302) a la interfaz o muestra una página HTML de error; "
                                   "no devuelve JSON.",
}

# Clase de datos de los parámetros de consulta de las rutas exentas (no tienen esquema que los declare).
CONSULTA_EXENTAS: dict[tuple[str, str], dict[str, str]] = {
    ("GET", "/api/oidc/callback"): {"state": "credencial", "code": "credencial", "error": "operativo"},
}

# Rutas de la API que todavía no se migraron. El test de cobertura exige que cada una esté acá o tenga
# esquema, y que ninguna figure en dos listas.
PENDIENTES: tuple[tuple[str, str], ...] = ()


def esquema_de(metodo: str, camino: str) -> dict | None:
    return ESQUEMAS.get((metodo.upper(), camino))


def nombre_componente(operacion_id: str, parte: str) -> str:
    """Nombre en `components.schemas`: «postApiSession» + «Entrada» -> «PostApiSessionEntrada»."""
    return operacion_id[:1].upper() + operacion_id[1:] + parte
