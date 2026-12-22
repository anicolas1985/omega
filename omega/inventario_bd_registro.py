"""Registro de clasificación de la base SQLite: fuente única de `tabla.columna → clase de dato`.

Lo usa `omega/inventario_bd.py` para generar `docs/seguridad/inventario-datos-bd.md`. El vocabulario de clases es
el de la API (`esquemas_api.DATOS`); no se redefine acá. `tests/test_inventario_bd.py` falla si una columna del
esquema real no figura, si figura una que ya no existe o si una clase no está en el vocabulario.

Formato de cada tabla (ver `_t`):
- `proposito`: una frase.
- `retencion`: qué la limpia y cuándo (verificado leyendo el código; «no se borra» si nada la limpia).
- `proteccion`: cómo queda en reposo.
- `columnas`: `columna → clase` o `columna → (clase, nota)`.
- `lee` / `escribe`: endpoints de `docs/api/openapi.json` («MÉTODO /ruta») de los que consta que leen o escriben la
  tabla. Lo que no se pudo determinar leyendo el código queda en `nota_endpoints` y el documento lo marca así.
  El test comprueba que cada ruta citada exista en la especificación.
"""
from __future__ import annotations

C, P, F, H, O, G = "credencial", "personal", "codigo-fuente", "hallazgo", "operativo", "configuracion"

# Todas las tablas entran en el respaldo: `omega/respaldo.py` copia la base completa con la API de backup de SQLite.
RESPALDO = "Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite."

CLARO = "Texto plano en SQLite, sin cifrado de campo."

# Columnas cuyo nombre parece un secreto pero no lo es. Una excepción sin motivo no pasa la revisión.
EXCEPCIONES_DE_NOMBRE = {
    ("settings", "key"): "Nombre del ajuste, no una clave criptográfica.",
    ("storage_settings", "key"): "Nombre del ajuste, no una clave criptográfica.",
    ("users", "totp_enabled"): "Indicador 0/1 de que el usuario activó el segundo factor.",
    ("users", "totp_last"): "Contador del último intervalo TOTP aceptado, para impedir su reuso; no permite generar códigos.",
    ("curl_resultados", "captura_hash"): "Huella SHA-256 de integridad de la captura, no un secreto.",
    ("input_sources", "secret_alias"): "Nombre (alias) del secreto en la bóveda; el valor no está en la base.",
}

TABLAS: dict[str, dict] = {}


def _t(nombre: str, proposito: str, retencion: str, proteccion: str, columnas: dict,
       lee: tuple = (), escribe: tuple = (), nota_endpoints: str = "") -> None:
    TABLAS[nombre] = {"proposito": proposito, "retencion": retencion, "proteccion": proteccion,
                      "columnas": columnas, "lee": lee, "escribe": escribe, "nota_endpoints": nota_endpoints}


BORRA_EVALUACION = "Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`)."

# ------------------------------------------------------------------ cuentas, sesiones y auditoría
_t("users", "Cuentas locales y de SSO con su rol, su contraseña y su segundo factor.",
   "No se borra: una cuenta se desactiva (`active=0`).",
   "Contraseña: PBKDF2-HMAC-SHA256 con sal propia (`salt`, `pw_hash`, `iterations`). `totp_secret`: cifrado con age "
   "(`age-v1:`) si el Core tiene identidad age montada; en claro si no la tiene (modo local, el Core avisa al arrancar). "
   "`recovery`: lista de hashes SHA-256 de los códigos de recuperación.",
   {"username": P, "display": P, "role": O, "salt": (C, "Sal PBKDF2 por usuario."),
    "pw_hash": (C, "Hash PBKDF2-HMAC-SHA256 en hexadecimal."), "iterations": O, "active": O, "failures": O,
    "locked_until": O, "created": O, "updated": O, "source": (O, "`local` o el proveedor de SSO."),
    "external_id": (P, "Identificador del usuario en Entra ID."), "must_change": O,
    "totp_secret": (C, "Cifrado con age si hay identidad; en claro si no."), "totp_enabled": O, "totp_last": O,
    "recovery": (C, "Hashes SHA-256, no los códigos.")},
   lee=("GET /api/users", "GET /api/session"),
   escribe=("POST /api/users", "POST /api/users/{usuario}", "POST /api/session", "POST /api/session/password",
            "POST /api/session/mfa/setup", "POST /api/session/mfa/enable", "POST /api/session/mfa/disable",
            "GET /api/oidc/callback"),
   nota_endpoints="Además la leen el inicio de sesión y la validación de permisos de toda ruta con sesión.")

_t("sessions", "Sesiones web abiertas (una fila por cookie vigente).",
   "Vencen a las `SESSION_HOURS` horas; se purgan al abrir otra sesión (`auth.open_session`) y al validar una vencida.",
   "El token no se guarda: solo su hash SHA-256 (`token_hash`). El resto, en claro.",
   {"token_hash": (C, "Hash SHA-256 del token de la cookie."), "username": P, "created": O, "expires": O,
    "last_seen": O},
   escribe=("POST /api/session", "POST /api/session/logout", "GET /api/oidc/callback"),
   nota_endpoints="La lee toda ruta que exige sesión, al validar la cookie.")

_t("audit_log", "Registro de auditoría de las acciones sensibles (quién, qué, sobre qué).",
   "Solo agregado: dos triggers rechazan UPDATE y DELETE. No tiene vencimiento ni purga.",
   CLARO + " Triggers `audit_log_append_only_update` y `audit_log_append_only_delete`.",
   {"id": O, "at": O, "actor": (P, "Usuario; en un login fallido puede ser lo que escribió quien intentó entrar."),
    "action": O, "resource": O, "detail": (P, "Texto libre; en eventos de sesión incluye `ip=<dirección>`.")},
   lee=("GET /api/audit",),
   nota_endpoints="Escritura: no determinado por ruta; la hace `auth.audit()` desde muchas rutas.")

_t("alcance_lector", "Productos y colecciones que puede ver cada usuario con rol lector.",
   "Se reemplaza entero en cada asignación. No se borra al desactivar el usuario.", CLARO,
   {"username": P, "node_id": O},
   escribe=("POST /api/v3/users/{usuario}/scope",),
   nota_endpoints="Lectura: no determinado por ruta; filtra lo que ve el rol lector.")

_t("oidc_config", "Configuración del inicio de sesión con Entra ID (SSO). El secreto del cliente va en un archivo montado, no acá.",
   "Una sola fila (`id=1`), se sobrescribe. No se borra.", CLARO,
   {"id": O, "tenant": G, "client_id": G, "redirect_base": G, "roles": G, "enabled": G, "updated": O,
    "updated_by": P},
   lee=("GET /api/settings/sso", "GET /api/oidc/status"), escribe=("POST /api/settings/sso",))

_t("oidc_pending", "Inicios de sesión SSO a medio hacer (`state`, `nonce`, verificador PKCE).",
   "Un solo uso: se borra la fila al volver de Entra ID. Las abandonadas se purgan a los 10 minutos, pero solo "
   "cuando alguien inicia otro login (`oidc.authorize_url`).",
   CLARO + " Son valores de un solo uso con vida de 10 minutos.",
   {"state": (C, "Anti-CSRF del flujo, un solo uso."), "nonce": (C, "Un solo uso."),
    "verifier": (C, "Verificador PKCE; con él se canjea el código."), "created": O},
   escribe=("GET /api/oidc/login", "GET /api/oidc/callback"))

# ------------------------------------------------------------------ evaluaciones y sus insumos
_t("evaluations", "Cada evaluación de seguridad: su estado, su prioridad y la credencial con la que los Jobs devuelven resultados.",
   "Se borra a pedido (`POST /api/evaluations/{evaluacion}/delete`), solo si terminó y no tiene versiones de informe archivadas.",
   CLARO + " El campo `token` se compara en claro (`hmac.compare_digest`), no como hash.",
   {"id": O, "input_id": O, "priority": O, "state": O,
    "token": (C, "Credencial de la evaluación, en claro; la usan solo los Jobs de OMEGA."), "note": O,
    "created": O, "updated": O},
   lee=("GET /api/evaluations", "GET /api/evaluations/{evaluacion}", "GET /api/v3/evaluations"),
   escribe=("POST /api/evaluations", "POST /api/evaluations/{evaluacion}/cancel",
            "POST /api/evaluations/{evaluacion}/delete"))

_t("inputs", "Archivos ZIP cargados para analizar (el contenido va a disco, acá solo su registro).",
   "El ZIP y la fila vencen según `OMEGA_RETENCION_FUENTES_DIAS` o el ajuste «dias_fuentes» (1 a 365, por defecto 7); "
   "la purga corre cada hora (`data.prune_inputs`) y no toca lo que usa una evaluación activa.",
   CLARO + " El ZIP vive en `inputs/` con permisos 0600.",
   {"id": O, "sha256": O, "filename": (F, "Nombre del archivo subido."), "created": O},
   nota_endpoints="No determinado por ruta: la escriben las rutas de carga y lanzamiento.")

_t("input_versions", "Versión que declara el propio código analizado (archivo VERSION).",
   "No se borra: la purga de fuentes borra `inputs` pero no esta tabla.", CLARO,
   {"input_id": O, "version": F, "origen": F},
   nota_endpoints="No determinado por ruta.")

_t("input_sources", "Cómo se obtuvo cada entrada (tipo de fuente y alias del secreto de lectura).",
   "No se borra: la purga de fuentes borra `inputs` pero no esta tabla.",
   CLARO + " El valor del secreto no está acá, solo su alias en la bóveda.",
   {"input_id": O, "source_type": O, "secret_alias": (G, "Alias en la bóveda, no el secreto.")},
   nota_endpoints="No determinado por ruta.")

_t("input_revisions", "Repositorio, revisión y referencia pedida de cada entrada clonada de Git.",
   "No se borra: la purga de fuentes borra `inputs` pero no esta tabla.", CLARO,
   {"input_id": O, "repository": F, "revision": F, "requested_ref": F},
   nota_endpoints="No determinado por ruta.")

_t("evaluation_context", "Repositorio del catálogo al que pertenece cada evaluación.",
   BORRA_EVALUACION, CLARO, {"evaluation_id": O, "repository_id": O},
   nota_endpoints="No determinado por ruta.")

_t("evaluation_contracts", "Contrato de ejecución congelado de la evaluación y su inventario de componentes.",
   BORRA_EVALUACION, CLARO,
   {"evaluation_id": O, "document": (G, "JSON del contrato: motores, imágenes y comandos."),
    "inventory": (F, "JSON del inventario de componentes (SBOM) del código analizado.")},
   lee=("GET /api/evaluations/{evaluacion}/runtime-contract",))

_t("run_commands", "Comandos congelados que ejecuta cada motor en la evaluación.",
   BORRA_EVALUACION, CLARO, {"evaluation_id": O, "commands": G, "trial": O},
   nota_endpoints="No determinado por ruta.")

_t("run_checks", "Controles elegidos para la evaluación.", BORRA_EVALUACION, CLARO,
   {"evaluation_id": O, "checks": G}, nota_endpoints="No determinado por ruta.")

_t("run_selection", "Motores elegidos para la evaluación.", BORRA_EVALUACION, CLARO,
   {"evaluation_id": O, "motors": G}, nota_endpoints="No determinado por ruta.")

_t("run_labels", "Nombre de la fuente y rama con que se muestra la evaluación.", BORRA_EVALUACION, CLARO,
   {"evaluation_id": O, "source_name": F, "branch": F}, nota_endpoints="No determinado por ruta.")

_t("run_retries", "Relación entre una evaluación y su reintento.",
   "Se borra con la evaluación (padre o hijo).", CLARO, {"parent_id": O, "child_id": O},
   nota_endpoints="No determinado por ruta.")

_t("coverage_backlog", "Capacidades y tecnologías que la evaluación no pudo cubrir.",
   BORRA_EVALUACION, CLARO,
   {"evaluation_id": O, "capability": O, "technology": F}, lee=("GET /api/v3/backlog",))

_t("engine_tasks", "Estado de cada tarea de motor (etapa, Job de Kubernetes, código de salida).",
   BORRA_EVALUACION, CLARO,
   {"evaluation_id": O, "motor": O, "stage": O, "state": O, "started": O, "finished": O,
    "detail": (O, "Mensaje de estado; puede incluir rutas del código analizado."), "exit_code": O,
    "heartbeat": O, "job": O, "execution_details": (O, "JSON con detalles de ejecución del Job.")},
   nota_endpoints="No determinado por ruta; las actualiza el Worker.")

_t("artifacts", "Resultado de cada motor: huella y nombre del archivo en `results/`.",
   BORRA_EVALUACION, CLARO + " El contenido del resultado vive en disco, no en la base.",
   {"evaluation_id": O, "motor": O, "sha256": O, "filename": O, "created": O},
   lee=("GET /api/evaluations/{evaluacion}/artifacts/{motor}",),
   escribe=("POST /internal/result/{evaluacion}/{motor}",))

_t("scan_members", "Pertenencia de cada evaluación a un lanzamiento (raíz, perfil y política).",
   "No se borra al borrar la evaluación.", CLARO,
   {"eid": O, "root": O, "profile": G, "policy": G}, nota_endpoints="No determinado por ruta.")

_t("scan_profiles", "Perfiles de análisis definidos por los usuarios.",
   "Se borra a pedido (`save_profile` con `delete`) si ninguna programación lo usa.", CLARO,
   {"id": O, "name": G, "description": G, "selection": G},
   escribe=("POST /api/v3/profiles",), lee=("GET /api/v3/variants",))

_t("scan_variants", "Variantes de análisis (plantilla, parámetro y si bloquean).",
   "No se borra: se desactiva (`active=0`).", CLARO,
   {"id": O, "template": G, "name": G, "parameter": G, "included": G, "blocking": G, "active": G,
    "creator": P, "created": O},
   escribe=("POST /api/v3/variants",), lee=("GET /api/v3/variants",))

# ------------------------------------------------------------------ hallazgos, excepciones y validaciones
_t("excepciones_hallazgo", "Excepciones de riesgo aprobadas por hallazgo y repositorio (solicitud, aprobación, vencimiento).",
   "No se borra: se revoca (`estado='revocada'`).", CLARO,
   {"id": O, "repository_id": O, "finding_id": H, "regla": H, "ruta": F,
    "justificacion": (P, "Texto libre del solicitante; puede nombrar personas."),
    "solicitado_por": P, "solicitado_en": O, "aprobado_por": P, "aprobado_en": O, "vence": O, "estado": O,
    "revocado_por": P, "revocado_en": O},
   nota_endpoints="Ninguna ruta de la API la escribe ni la lee hoy: `omega/excepciones.py` solo la usa el análisis (`analisis.aplicar`).")

_t("validaciones_dinamicas", "Validaciones DAST de un hallazgo (método, ruta y evidencia HTTP).",
   "Se reemplaza al guardar y se borra con la evaluación.", CLARO,
   {"id": O, "evaluation_id": O, "hallazgo": H, "estado": H, "motivo": H, "metodo": H, "ruta": F,
    "estado_http": H, "fragmento": (H, "Hasta 300 caracteres de la respuesta HTTP."), "imagen": O,
    "commit_sha": F, "registrado_en": O, "archivo": F, "linea": F, "detalle_estado": H},
   lee=("GET /api/evaluations/{evaluacion}/dast",), escribe=("POST /api/evaluations/{evaluacion}/dast",))

_t("dast_historial", "Historial de las validaciones dinámicas guardadas (huella y resumen).",
   BORRA_EVALUACION, CLARO,
   {"id": O, "evaluation_id": O, "registrado_en": O, "origen": O, "actor": P, "sha256": O,
    "resumen": (H, "Resumen de los resultados.")},
   nota_endpoints="No determinado por ruta.")

_t("curl_pruebas", "Pruebas HTTP ad-hoc por objeto del catálogo, con todas sus revisiones. El curl se guarda ya con los secretos tapados.",
   "No se borra: el borrado es lógico (`borrada=1`) y las revisiones anteriores quedan.",
   CLARO + " Los valores `${SECRETO:alias}` no se guardan: se leen de la bóveda al ejecutar.",
   {"id": O, "revision": O, "objeto": O,
    "prueba": (G, "JSON de la prueba: curl ya tapado, aserciones y variables declaradas."),
    "creada": O, "creada_por": P, "borrada": O},
   lee=("GET /api/curls", "GET /api/objetos/{repositorio}/curls", "GET /api/objetos/{repositorio}/curls/{prueba}"),
   escribe=("POST /api/objetos/{repositorio}/curls", "POST /api/objetos/{repositorio}/curls/{prueba}",
            "POST /api/objetos/{repositorio}/curls/{prueba}/borrar", "POST /api/objetos/{repositorio}/curls-plantilla"))

_t("curl_variables", "Variables de las pruebas curl por nodo del catálogo (se heredan hacia abajo).",
   "Se reemplazan enteras al guardar. No se borran al borrar el nodo.",
   CLARO + " Los secretos deben ir a la bóveda con `${SECRETO:alias}`; la base no impide guardar uno acá.",
   {"objeto": O, "nombre": G, "valor": (G, "Texto de una línea de hasta 4 KiB; no se valida que no sea un secreto.")},
   lee=("GET /api/objetos/{repositorio}/curls-variables",), escribe=("POST /api/objetos/{repositorio}/curls-variables",))

_t("curl_resultados", "Resultado de cada paso y de cada prueba curl en una evaluación, con la captura SVG.",
   BORRA_EVALUACION + " Una corrida nueva reemplaza la anterior de la misma evaluación.",
   CLARO + " El texto ya sale tapado de `variables.ejecutar_prueba`, pero el tapado se basa en patrones.",
   {"evaluation_id": O, "prueba_id": O, "paso": O, "revision": O, "objeto": O, "nombre": O, "veredicto": H,
    "motivo": (H, "Puede citar la respuesta del sistema probado."),
    "asercion": H, "esperado": H, "obtenido": (H, "Fragmento de la respuesta del sistema probado, recortado y tapado."),
    "inicio": O, "duracion_ms": O, "captura_hash": O,
    "captura_svg": (H, "Captura de la respuesta HTTP en SVG."), "severidad": H},
   lee=("GET /api/evaluations/{evaluacion}/curls", "GET /api/evaluations/{evaluacion}/curls/{prueba}/captura.svg"),
   escribe=("POST /internal/curls/{evaluacion}",))

# ------------------------------------------------------------------ informes
_t("report_versions", "Versiones de informe archivadas con su flujo borrador, revisión y publicación.",
   "Inmutable: triggers impiden borrarla y cambiar el contenido. No tiene vencimiento, y bloquea el borrado de su evaluación.",
   CLARO + " Triggers `report_content_immutable`, `report_closed_immutable` y `report_no_delete`; `sha256` ata el contenido.",
   {"id": O, "evaluation_id": O, "kind": O, "version": O, "state": O, "partial": O,
    "content": (H, "Informe completo en JSON: hallazgos, evidencias y rutas del código."),
    "sha256": O, "created_by": P, "created": O, "submitted_by": P, "submitted": O, "reviewed_by": P,
    "reviewed": O, "justification": (P, "Texto libre del revisor."), "published_by": P, "published": O},
   lee=("GET /api/reports", "GET /api/reports/{version}", "GET /api/reports/{version}/{formato}",
        "GET /api/evaluations/{evaluacion}/report-versions"),
   escribe=("POST /api/evaluations/{evaluacion}/reports/{informe}/drafts", "POST /api/reports/{version}/{accion}"))

# ------------------------------------------------------------------ catálogo, portafolio y programación
_t("catalog_nodes", "Árbol del catálogo: institución, producto, componente y repositorio.",
   "No se borra.", CLARO,
   {"id": O, "kind": O, "parent_id": O, "name": (F, "Nombre de repositorios y productos."), "created": O},
   lee=("GET /api/catalog",), escribe=("POST /api/catalog",))

_t("portfolio_groups", "Colecciones de repositorios.", "No se borra.", CLARO, {"id": O, "name": G},
   escribe=("POST /api/catalog/collections",), nota_endpoints="Lectura: no determinado por ruta.")

_t("portfolio_members", "Repositorios de cada colección.", "No se borra.", CLARO, {"group_id": O, "repo_id": O},
   escribe=("POST /api/catalog/collections",), nota_endpoints="Lectura: no determinado por ruta.")

_t("production_branches", "Rama productiva declarada de cada repositorio.", "Se sobrescribe. No se borra.", CLARO,
   {"repo_id": O, "branch": F}, escribe=("POST /api/v3/production-branch",),
   nota_endpoints="Lectura: no determinado por ruta.")

_t("architecture_revisions", "Revisiones de la arquitectura declarada de cada repositorio.", "No se borra.", CLARO,
   {"repository_id": O, "revision": O, "sha256": O,
    "snapshot": (F, "JSON de la arquitectura: componentes, flujos y diagramas."), "created": O},
   lee=("GET /api/architectures/{repositorio}",),
   escribe=("POST /api/architectures/{repositorio}", "POST /api/architectures/{repositorio}/reconcile"))

_t("schedules", "Programaciones de análisis recurrentes con el pedido congelado en `payload`.",
   "Se borra a pedido (`POST /api/v3/schedule-delete`); las pausadas se conservan.", CLARO +
   " El `payload` lleva el alias del secreto de lectura, no su valor.",
   {"id": O, "owner": P, "payload": (F, "JSON: origen, rama, controles, comandos e imágenes; sin secretos."),
    "cadence": G, "anchor": O, "due": O, "state": O, "version": O, "last_run": O, "note": O},
   lee=("GET /api/v3/schedules",),
   escribe=("POST /api/v3/schedules", "POST /api/v3/schedule-pause", "POST /api/v3/schedule-resume",
            "POST /api/v3/schedule-delete"))

_t("v3_pipeline_tokens", "Token de CI de cada repositorio, para consultar el resultado desde un pipeline.",
   "Se borra al revocar (`POST /api/v3/pipeline-token`); rotar lo reemplaza.",
   "Solo se guarda el hash SHA-256 (`digest`); el token se muestra una sola vez.",
   {"repository": O, "digest": (C, "SHA-256 del token."), "created": O},
   escribe=("POST /api/v3/pipeline-token",), lee=("GET /api/v3/pipeline",))

# ------------------------------------------------------------------ configuración e integraciones
_t("settings", "Ajustes clave/valor de avisos e inteligencia de amenazas.",
   "Se sobrescribe. No se borra.", "Texto plano en SQLite, sin cifrado de campo. La clave `avisos_webhook` guarda solo la referencia `boveda:omega-avisos-webhook`; "
   "la URL del webhook va cifrada con age en la bóveda. Sin bóveda (Docker local) queda la URL en claro.",
   {"key": G, "value": (C, "Mixto: la clave `avisos_webhook` guarda una referencia a la bóveda o, sin bóveda, una URL HTTPS que suele llevar un token."),
    "updated": O, "updated_by": P},
   lee=("GET /api/settings/avisos", "GET /api/settings/inteligencia"),
   escribe=("POST /api/settings/avisos", "POST /api/settings/inteligencia"))

_t("storage_settings", "Ajustes de almacenamiento y de hosts permitidos para las pruebas curl.",
   "Se sobrescribe. No se borra.", CLARO, {"key": G, "value": G},
   lee=("GET /api/settings/almacenamiento", "GET /api/curls/ajustes"),
   escribe=("POST /api/settings/almacenamiento", "POST /api/curls/ajustes"))

_t("control_commands", "Comandos configurados de cada control.", "Se sobrescribe. No se borra.", CLARO,
   {"control": O, "value": G}, lee=("GET /api/v3/controls",), escribe=("POST /api/v3/controls/{control}/command",))

_t("v3_check_defaults", "Controles marcados por defecto (una sola fila).", "Se sobrescribe.", CLARO,
   {"id": O, "value": G}, lee=("GET /api/v3/controls",), escribe=("POST /api/v3/controls",))

_t("product_check_defaults", "Controles marcados por defecto de cada producto.", "Se sobrescribe. No se borra.", CLARO,
   {"product": O, "value": G}, lee=("GET /api/v3/controls",), escribe=("POST /api/v3/controls",))

_t("v3_git_policy", "Proveedores de Git permitidos (una sola fila).", "Se sobrescribe.", CLARO,
   {"id": O, "providers": G}, lee=("GET /api/v3/git-providers",), escribe=("POST /api/v3/git-providers",))

_t("defectdojo_config", "Destino de la integración con DefectDojo. El token va en la bóveda, no acá.",
   "Una sola fila (`id=1`), se sobrescribe.", CLARO,
   {"id": O, "url": G, "product_type": G, "mode": G, "verify_tls": G, "updated": O, "updated_by": P},
   lee=("GET /api/settings/defectdojo",), escribe=("POST /api/settings/defectdojo",))

_t("defectdojo_sends", "Envíos de hallazgos a DefectDojo y su resultado.",
   "No se borra, ni siquiera al borrar la evaluación.", CLARO,
   {"id": O, "evaluation_id": O, "state": O, "findings": O,
    "detail": (O, "Mensaje del resultado del envío."), "requested_by": P, "created": O, "test_id": O},
   lee=("GET /api/evaluations/{evaluacion}/defectdojo", "GET /api/evaluations/{evaluacion}/defectdojo/resumen"),
   escribe=("POST /api/evaluations/{evaluacion}/defectdojo",))

_t("defectdojo_scheduled", "Envíos a DefectDojo que dependen de una programación.",
   BORRA_EVALUACION, CLARO, {"evaluation_id": O, "schedule_id": O}, nota_endpoints="No determinado por ruta.")

_t("avisos_criticos", "Avisos de evaluaciones con hallazgos críticos y su entrega al webhook.",
   "No se borra, ni siquiera al borrar la evaluación.", CLARO,
   {"evaluation_id": O, "created": O, "criticos": H, "nuevos": H, "prioridades": H, "visto_por": P, "visto": O,
    "canal": O, "intentos": O, "canal_detalle": (O, "Estado del envío; no lleva la URL del webhook.")},
   lee=("GET /api/avisos",), escribe=("POST /api/avisos/{evaluacion}/visto",),
   nota_endpoints="La creación del aviso: no determinado por ruta.")

_t("bases_actualizaciones", "Pedidos de actualización de las bases de vulnerabilidades de los motores.",
   "No se borra.", CLARO,
   {"id": O, "motor": O, "estado": O, "usuario": P, "pedido": O, "fin": O, "lote": O, "nota": O},
   lee=("GET /api/settings/bases",), escribe=("POST /api/settings/bases/actualizar",))

_t("kev", "Catálogo KEV de CISA (vulnerabilidades explotadas), copia de una fuente pública.",
   "Se reemplaza entero en cada actualización.", CLARO,
   {"cve": O, "added": O, "name": O, "ransomware": O},
   lee=("GET /api/settings/inteligencia",), escribe=("POST /api/settings/inteligencia/refresh",))

_t("epss", "Puntaje EPSS de cada CVE consultado, copia de una fuente pública.",
   "Se reescribe al vencer el TTL; no se borra.", CLARO,
   {"cve": O, "score": O, "percentile": O, "date": O, "fetched": O},
   nota_endpoints="No determinado por ruta.")

_t("intel_status", "Estado de la última actualización de cada fuente de inteligencia.",
   "Se sobrescribe por fuente.", CLARO,
   {"source": O, "fetched": O, "ok": O, "detail": O, "items": O},
   lee=("GET /api/settings/inteligencia",), escribe=("POST /api/settings/inteligencia/refresh",))

# Relaciones entre tablas. La base no declara claves foráneas: son las que usa el código.
RELACIONES = (
    ("sessions.username", "users.username"), ("alcance_lector.username", "users.username"),
    ("alcance_lector.node_id", "catalog_nodes.id"), ("alcance_lector.node_id", "portfolio_groups.id"),
    ("evaluations.input_id", "inputs.id"),
    ("evaluation_context.evaluation_id", "evaluations.id"), ("evaluation_context.repository_id", "catalog_nodes.id"),
    ("evaluation_contracts.evaluation_id", "evaluations.id"), ("run_commands.evaluation_id", "evaluations.id"),
    ("run_checks.evaluation_id", "evaluations.id"), ("run_selection.evaluation_id", "evaluations.id"),
    ("run_labels.evaluation_id", "evaluations.id"), ("run_retries.parent_id", "evaluations.id"),
    ("run_retries.child_id", "evaluations.id"), ("coverage_backlog.evaluation_id", "evaluations.id"),
    ("engine_tasks.evaluation_id", "evaluations.id"), ("artifacts.evaluation_id", "evaluations.id"),
    ("scan_members.eid", "evaluations.id"), ("input_versions.input_id", "inputs.id"),
    ("input_sources.input_id", "inputs.id"), ("input_revisions.input_id", "inputs.id"),
    ("validaciones_dinamicas.evaluation_id", "evaluations.id"), ("dast_historial.evaluation_id", "evaluations.id"),
    ("curl_resultados.evaluation_id", "evaluations.id"), ("curl_resultados.prueba_id", "curl_pruebas.id"),
    ("curl_pruebas.objeto", "catalog_nodes.id"), ("curl_variables.objeto", "catalog_nodes.id"),
    ("report_versions.evaluation_id", "evaluations.id"), ("catalog_nodes.parent_id", "catalog_nodes.id"),
    ("portfolio_members.group_id", "portfolio_groups.id"), ("portfolio_members.repo_id", "catalog_nodes.id"),
    ("production_branches.repo_id", "catalog_nodes.id"), ("architecture_revisions.repository_id", "catalog_nodes.id"),
    ("excepciones_hallazgo.repository_id", "catalog_nodes.id"), ("v3_pipeline_tokens.repository", "catalog_nodes.id"),
    ("product_check_defaults.product", "catalog_nodes.id"), ("defectdojo_sends.evaluation_id", "evaluations.id"),
    ("defectdojo_scheduled.evaluation_id", "evaluations.id"), ("defectdojo_scheduled.schedule_id", "schedules.id"),
    ("avisos_criticos.evaluation_id", "evaluations.id"),
)

# Hallazgos del relevamiento: datos sensibles en claro o sin retención definida. No se corrigen en el mismo cambio que
# el inventario. Cada uno: (título, tablas, qué se vio, recomendación).
HALLAZGOS = (
    ("URL del webhook de avisos (resuelto con límite)", "settings",
     "La URL HTTPS del webhook suele llevar un token. Con la bóveda disponible se guarda cifrada con age (alias reservado "
     "`omega-avisos-webhook`, uso `avisos`) y `settings.avisos_webhook` guarda solo `boveda:<alias>`; un valor en claro anterior "
     "se migra al arrancar el Core, con la bóveda comprobada antes de borrar el claro. Sin identidad age (Docker local) la URL "
     "sigue en claro y el Core lo avisa al arrancar. Mientras el webhook está en la bóveda no llega al respaldo de la base.",
     "Montar la identidad age en todo entorno que no sea de prueba. Si la identidad se pierde hay que volver a cargar el webhook: "
     "sin ella no se envían avisos (falla cerrada)."),
    ("Credencial de evaluación en claro", "evaluations",
     "`evaluations.token` es la credencial con la que los Jobs leen la entrada y devuelven resultados. Se guarda y se compara en "
     "claro (`data.token`, `data.authenticated`), a diferencia de `sessions` y `v3_pipeline_tokens`, que guardan solo un hash. "
     "Mitigante: `authenticated` solo la acepta mientras la evaluación está en `running` o `cancelling`.",
     "Derivarla con HMAC a partir de una clave del servidor (bóveda) o guardar su hash. Hoy `data.token` la relee para armar los Jobs, "
     "así que cualquiera de las dos opciones exige cambiar ese flujo."),
    ("Secreto TOTP en claro sin identidad age", "users",
     "Sin identidad age montada (Docker local) `users.totp_secret` queda en base32 en claro. El Core lo avisa al arrancar; "
     "con identidad se cifra al primer ingreso (`omega/totp_secreto.py`).",
     "Montar la identidad age en todo entorno que no sea de prueba. Ya figura como P1 en `docs/seguridad/README.md`."),
    ("Valores de variables curl sin control de secretos", "curl_variables",
     "`curl_variables.valor` guarda texto plano y la validación solo revisa nombre, largo y saltos de línea. Los secretos deberían ir a la "
     "bóveda con `${SECRETO:alias}`, pero nada impide pegar uno como valor de variable.",
     "Aplicar al valor la misma detección de secretos que usa el analizador de curl, o avisar en la interfaz que son valores visibles."),
    ("Respuestas de sistemas probados sin plazo de vencimiento propio", "curl_resultados",
     "`obtenido`, `esperado`, `motivo` y `captura_svg` guardan fragmentos de respuestas HTTP y una captura SVG de hasta 2 MB por prueba. "
     "Salen tapados por patrones, que pueden no cubrir todo dato personal o secreto. Solo se borran con la evaluación o al repetir la corrida.",
     "Definir un plazo de conservación para las capturas y registrar qué patrones de tapado se aplican."),
    ("Datos personales sin plazo de conservación", "audit_log, users, report_versions",
     "`audit_log` (usuario, dirección de red y texto libre) es de solo agregado y no vence; `users` no se borra, solo se desactiva; "
     "`report_versions` es inmutable y bloquea el borrado de su evaluación. No hay un plazo ni un procedimiento de supresión.",
     "Definir con el área legal el plazo de cada una y, si hace falta, un procedimiento de seudonimización que respete los triggers de inmutabilidad."),
    ("Filas que sobreviven al borrado de la evaluación", "avisos_criticos, defectdojo_sends, scan_members, input_versions, input_sources, input_revisions",
     "`data.delete_evaluation` no las limpia, y la purga de fuentes (`prune_inputs`) borra solo `inputs`. Contienen identificadores, "
     "nombres de repositorio y ramas, y el nombre del usuario que pidió el envío.",
     "Agregarlas a la lista de tablas que borra `delete_evaluation` y a `prune_inputs`, o documentar por qué se conservan."),
    ("Retención indefinida de tablas históricas", "bases_actualizaciones, defectdojo_sends, curl_pruebas, excepciones_hallazgo",
     "Nada las poda. Crecen sin límite y guardan nombres de usuario.",
     "Definir un plazo o una purga por antigüedad."),
    ("Estado de un login SSO abandonado", "oidc_pending",
     "`state`, `nonce` y el verificador PKCE están en claro. Los pendientes viejos se purgan solo cuando alguien inicia otro login.",
     "Purgarlos también en el hilo de retención. El riesgo es bajo: vencen a los 10 minutos y son de un solo uso."),
    ("El respaldo contiene todo en claro", "todas",
     "`omega/respaldo.py` escribe un `tar.gz` sin cifrar con toda la base: hashes de contraseñas, `evaluations.token`, la URL del webhook "
     "y, en modo local, secretos TOTP en claro.",
     "Tratar el respaldo como un secreto: cifrarlo (por ejemplo con age) y restringir quién lo lee y dónde se guarda."),
)
