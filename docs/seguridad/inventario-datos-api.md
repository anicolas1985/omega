# Inventario de datos de la API

Generado con `python3 -m omega.openapi inventario` desde los esquemas de `omega/esquemas_api.py`. No se edita a mano: `tests/test_inventario_datos_api.py` falla si se desvía de la especificación. La especificación completa está en `docs/api/openapi.json` (se regenera con `python3 -m omega.openapi especificacion`).

120 operaciones, 2045 campos inventariados. La clasificación sale de `x-omega-datos` y «Obligatorio» indica si el campo es requerido dentro de su objeto.

## Resumen por clasificación

| Clasificación | Campos | Significado |
|---|---|---|
| credencial | 23 | Secreto que autentica o autoriza: contraseñas, tokens, códigos TOTP y de recuperación. |
| personal | 74 | Dato que identifica a una persona: usuario, nombre, correo, dirección de red. |
| codigo-fuente | 161 | Código, rutas de archivos o contenido de los repositorios analizados. |
| hallazgo | 308 | Resultado de un análisis de seguridad: vulnerabilidades, secretos detectados, evidencias. |
| operativo | 1123 | Estado, identificadores, contadores y metadatos de funcionamiento de OMEGA. |
| configuracion | 340 | Ajustes de la instalación, de integraciones y de políticas. |
| publico | 16 | Información que el Core publica sin sesión. |

### Datos personales: endpoints donde viajan

- `GET /api/admin/promocion`: salida
- `GET /api/audit`: salida
- `GET /api/avisos`: salida
- `GET /api/curls`: salida
- `GET /api/evaluations/{evaluacion}`: salida
- `GET /api/evaluations/{evaluacion}/curls`: salida
- `GET /api/evaluations/{evaluacion}/dast`: salida
- `GET /api/evaluations/{evaluacion}/defectdojo`: salida
- `GET /api/evaluations/{evaluacion}/report-versions`: salida
- `GET /api/evaluations/{evaluacion}/reports/{informe}`: salida
- `GET /api/objetos/{repositorio}/curls`: salida
- `GET /api/objetos/{repositorio}/curls/{prueba}`: salida
- `GET /api/reports`: salida
- `GET /api/reports/{version}`: salida
- `GET /api/session`: salida
- `GET /api/settings/avisos`: salida
- `GET /api/settings/bases`: salida
- `GET /api/settings/defectdojo`: salida
- `GET /api/settings/sso`: salida
- `GET /api/users`: salida
- `GET /api/v3/schedules`: salida
- `GET /api/v3/variants`: salida
- `POST /api/admin/promocion`: salida
- `POST /api/avisos/{evaluacion}/visto`: salida
- `POST /api/evaluations/{evaluacion}/reports/{informe}/drafts`: salida
- `POST /api/objetos/{repositorio}/curls`: salida
- `POST /api/objetos/{repositorio}/curls/{prueba}`: salida
- `POST /api/reports/{version}/{accion}`: salida
- `POST /api/session`: entrada, salida
- `POST /api/session/password`: salida
- `POST /api/settings/avisos`: salida
- `POST /api/settings/bases/actualizar`: salida
- `POST /api/settings/defectdojo`: salida
- `POST /api/settings/sso`: salida
- `POST /api/users`: entrada, salida
- `POST /api/users/{usuario}`: salida

### Credenciales: endpoints donde viajan

- `GET /api/oidc/callback`: entrada
- `POST /api/boveda`: entrada
- `POST /api/curls/analizar`: entrada
- `POST /api/objetos/{repositorio}/curls`: entrada
- `POST /api/objetos/{repositorio}/curls/{prueba}`: entrada
- `POST /api/opa/simular`: entrada
- `POST /api/session`: entrada
- `POST /api/session/mfa/disable`: entrada
- `POST /api/session/mfa/enable`: entrada, salida
- `POST /api/session/mfa/setup`: salida
- `POST /api/session/password`: entrada
- `POST /api/settings/avisos`: entrada
- `POST /api/settings/defectdojo/token`: entrada
- `POST /api/users`: entrada
- `POST /api/users/{usuario}`: entrada
- `POST /api/v3/pipeline-token`: salida
- `POST /api/v3/repeat`: entrada

## Rutas exentas

Rutas de la API sin cuerpo JSON que describir, con el motivo:

- `GET /api/evaluations/{evaluacion}/curls/{prueba}/captura.svg`: Entrega la captura de la prueba como image/svg+xml (ya tapada, solo etiquetas de la lista blanca, con CSP de archivo y nosniff); no hay cuerpo JSON que describir. Los errores usan el esquema genérico. Clasificación: personal (posible): el SVG lleva hasta 16 KiB de cuerpo y cabeceras de la respuesta del servicio probado por paso (con los secretos tapados), que pueden incluir datos personales de ese servicio.
- `GET /api/oidc/callback`: Regreso desde Entra ID: redirige (302) a la interfaz o muestra una página HTML de error; no devuelve JSON.
- `GET /api/oidc/login`: Redirige (302) a Entra ID, o muestra una página HTML de error; no devuelve JSON.
- `GET /internal/input/{evaluacion}`: Entrega el ZIP de la fuente (application/zip) al Job; no hay cuerpo JSON que describir. Los errores usan el esquema genérico.

## Inconsistencias conocidas

Particularidades que el esquema modela como campos opcionales o nulables, sin cambiar los handlers:

- `GET /api/settings/sso` y `POST`: `enabled` es entero 0/1 (`GET /api/oidc/status` lo devuelve booleano); `updated` y `updated_by` solo existen si alguien guardó la configuración.
- `GET /api/evaluations/{id}/normalized` e informes: `context` es null sin repositorio del catálogo; `dast_motor` es null o un objeto según haya DAST.
- `GET /api/evaluations/{id}/reports/{informe}?format=json`: los informes ejecutivo y de remediación no traen `findings` (sí el técnico y `/normalized`); `summary`, `fragmentos`, `source_inventory` y `actions` dependen del tipo.
- Hallazgos normalizados: campos distintos por motor (`cve`, `package` y `fixed` solo en SCA; `framework` solo en checkov; `remediation` a veces ausente), `line` null en SCA, `epss` y `kev_fecha` null sin inteligencia. El esquema declara los conocidos y admite propiedades extra.
- Evaluaciones: `repository_id`, `repository`, `component` y `product` son null en evaluaciones sin repositorio del catálogo.
- `POST /api/v3/repeat`: responde 200 con la política `missing` y 201 con `branch` o `snapshot` (misma acción, distinto código).
- `POST /api/v3/schedule-pause` responde `{"paused": true}`; `schedule-resume` y `schedule-delete` responden `{"ok": true}` (claves distintas para acciones hermanas).
- `GET /api/architectures/{id}`: en la revisión 0, `sha256` y `created` son null y falta `resumen`.
- `GET /api/v3/repositories/{id}/diagrams` responde HTML (no JSON) con 200; solo `architecture` responde JSON. `cambios_detectados` y `rama_productiva` pueden ser null.
- Programaciones: el `payload` suma `profile_id`, `selection`, `pinned_variants`, `commands` e `images` solo con perfil o controles fijados.
- `GET`/`POST /api/settings/defectdojo`: `updated` y `updated_by` solo existen tras guardar; `verify_tls` es entero 1 en la salida y booleano en la entrada.
- `GET /api/settings/inteligencia`: `kev` y `epss` son null hasta el primer intento de actualización.
- `POST /api/evaluations/{id}/dast`: el cuerpo admite `actor` y `origen`, pero el servidor los ignora. `GET` devuelve `actor` null si los trajo el motor.
- `GET /api/v3/variants`: `options` es una lista heterogénea `[parámetro, valores]` (string y array).
- `GET /api/v3/controls`: `recipes[motor].details` expone la especificación del Job (imagen, uid/gid, cuenta de servicio, namespace, montajes): datos de configuración de la instalación para cualquier rol con permiso «leer».

## Datos guardados en la base

Lo que se guarda en SQLite, tabla por tabla y con la misma clasificación, está en [inventario-datos-bd.md](inventario-datos-bd.md) (se regenera con `python3 -m omega.inventario_bd`).

## Detalle por endpoint

### `GET /api/admin/imagenes`

Imágenes de los motores fijadas por @sha256.

Acceso: Sesión con el permiso «ajustes» (roles: admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `entorno` | string | configuracion | sí |
| salida 200 | `release` | string | publico | sí |
| salida 200 | `cosign_verificado_en` | string? | operativo | sí |
| salida 200 | `images[].motor` | string | operativo | sí |
| salida 200 | `images[].image` | string | configuracion | sí |
| salida 200 | `images[].cosign` | string | operativo | sí |

### `GET /api/admin/promocion`

PR de promoción desa → main abiertos.

Acceso: Sesión con el permiso «ajustes» (roles: admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `configurada` | boolean | configuracion | sí |
| salida 200 | `repo` | string | configuracion | sí |
| salida 200 | `desde` | string | configuracion | sí |
| salida 200 | `hacia` | string | configuracion | sí |
| salida 200 | `prs[].number` | integer | operativo | sí |
| salida 200 | `prs[].title` | string | operativo | sí |
| salida 200 | `prs[].url` | string | operativo | sí |
| salida 200 | `prs[].draft` | boolean | operativo | sí |
| salida 200 | `prs[].created` | string | operativo | sí |
| salida 200 | `prs[].author` | string | personal | sí |
| salida 503 | `error` | string | operativo | sí |

### `POST /api/admin/promocion`

Abrir el PR de promoción desa → main.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `creado` | boolean | operativo | sí |
| salida 200 | `pr.number` | integer | operativo | sí |
| salida 200 | `pr.title` | string | operativo | sí |
| salida 200 | `pr.url` | string | operativo | sí |
| salida 200 | `pr.draft` | boolean | operativo | sí |
| salida 200 | `pr.created` | string | operativo | sí |
| salida 200 | `pr.author` | string | personal | sí |
| salida 503 | `error` | string | operativo | sí |

### `GET /api/architectures/{repositorio}`

Arquitectura validada de un repositorio.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `repository_id` | string | operativo | sí |
| salida 200 | `revision` | integer | operativo | sí |
| salida 200 | `sha256` | string? | operativo | sí |
| salida 200 | `nodes[].id` | string | operativo | sí |
| salida 200 | `nodes[].estado` | string | operativo | sí |
| salida 200 | `nodes[].origin` | string | operativo | sí |
| salida 200 | `nodes[].zone` | string | operativo | sí |
| salida 200 | `nodes[].evidence[]` | string | hallazgo | sí |
| salida 200 | `nodes[].note` | string | operativo | sí |
| salida 200 | `nodes[].vigente` | boolean | operativo | sí |
| salida 200 | `nodes[].name` | string | codigo-fuente | sí |
| salida 200 | `nodes[].kind` | string | operativo | sí |
| salida 200 | `nodes[].x` | number | operativo | sí |
| salida 200 | `nodes[].y` | number | operativo | sí |
| salida 200 | `edges[].id` | string | operativo | sí |
| salida 200 | `edges[].estado` | string | operativo | sí |
| salida 200 | `edges[].origin` | string | operativo | sí |
| salida 200 | `edges[].zone` | string | operativo | sí |
| salida 200 | `edges[].evidence[]` | string | hallazgo | sí |
| salida 200 | `edges[].note` | string | operativo | sí |
| salida 200 | `edges[].vigente` | boolean | operativo | sí |
| salida 200 | `edges[].source` | string | operativo | sí |
| salida 200 | `edges[].target` | string | operativo | sí |
| salida 200 | `edges[].kind` | string | operativo | sí |
| salida 200 | `created` | string? | operativo | sí |
| salida 200 | `resumen.*` | integer | operativo | no |

### `POST /api/architectures/{repositorio}`

Guardar una revisión de la arquitectura.

Acceso: Sesión con el permiso «arquitectura» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `repository_id` | string | operativo | no |
| entrada (cuerpo) | `revision` | integer | operativo | sí |
| entrada (cuerpo) | `sha256` | string? | operativo | no |
| entrada (cuerpo) | `nodes[].id` | string | operativo | sí |
| entrada (cuerpo) | `nodes[].estado` | string | operativo | no |
| entrada (cuerpo) | `nodes[].origin` | string | operativo | no |
| entrada (cuerpo) | `nodes[].zone` | string | operativo | no |
| entrada (cuerpo) | `nodes[].evidence[]` | string | hallazgo | no |
| entrada (cuerpo) | `nodes[].note` | string | operativo | no |
| entrada (cuerpo) | `nodes[].vigente` | boolean | operativo | no |
| entrada (cuerpo) | `nodes[].name` | string | codigo-fuente | sí |
| entrada (cuerpo) | `nodes[].kind` | string | operativo | sí |
| entrada (cuerpo) | `nodes[].x` | number | operativo | sí |
| entrada (cuerpo) | `nodes[].y` | number | operativo | sí |
| entrada (cuerpo) | `edges[].id` | string | operativo | sí |
| entrada (cuerpo) | `edges[].estado` | string | operativo | no |
| entrada (cuerpo) | `edges[].origin` | string | operativo | no |
| entrada (cuerpo) | `edges[].zone` | string | operativo | no |
| entrada (cuerpo) | `edges[].evidence[]` | string | hallazgo | no |
| entrada (cuerpo) | `edges[].note` | string | operativo | no |
| entrada (cuerpo) | `edges[].vigente` | boolean | operativo | no |
| entrada (cuerpo) | `edges[].source` | string | operativo | sí |
| entrada (cuerpo) | `edges[].target` | string | operativo | sí |
| entrada (cuerpo) | `edges[].kind` | string | operativo | sí |
| entrada (cuerpo) | `created` | string? | operativo | no |
| entrada (cuerpo) | `resumen.*` | integer | operativo | no |
| salida 200 | `repository_id` | string | operativo | sí |
| salida 200 | `revision` | integer | operativo | sí |
| salida 200 | `sha256` | string? | operativo | sí |
| salida 200 | `nodes[].id` | string | operativo | sí |
| salida 200 | `nodes[].estado` | string | operativo | sí |
| salida 200 | `nodes[].origin` | string | operativo | sí |
| salida 200 | `nodes[].zone` | string | operativo | sí |
| salida 200 | `nodes[].evidence[]` | string | hallazgo | sí |
| salida 200 | `nodes[].note` | string | operativo | sí |
| salida 200 | `nodes[].vigente` | boolean | operativo | sí |
| salida 200 | `nodes[].name` | string | codigo-fuente | sí |
| salida 200 | `nodes[].kind` | string | operativo | sí |
| salida 200 | `nodes[].x` | number | operativo | sí |
| salida 200 | `nodes[].y` | number | operativo | sí |
| salida 200 | `edges[].id` | string | operativo | sí |
| salida 200 | `edges[].estado` | string | operativo | sí |
| salida 200 | `edges[].origin` | string | operativo | sí |
| salida 200 | `edges[].zone` | string | operativo | sí |
| salida 200 | `edges[].evidence[]` | string | hallazgo | sí |
| salida 200 | `edges[].note` | string | operativo | sí |
| salida 200 | `edges[].vigente` | boolean | operativo | sí |
| salida 200 | `edges[].source` | string | operativo | sí |
| salida 200 | `edges[].target` | string | operativo | sí |
| salida 200 | `edges[].kind` | string | operativo | sí |
| salida 200 | `created` | string? | operativo | sí |
| salida 200 | `resumen.*` | integer | operativo | no |
| salida 409 | `error` | string | operativo | sí |

### `POST /api/architectures/{repositorio}/reconcile`

Conciliar la arquitectura con una evaluación.

Acceso: Sesión con el permiso «arquitectura» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `evaluation_id` | string | operativo | sí |
| entrada (cuerpo) | `preview` | boolean | operativo | no |
| entrada (cuerpo) | `revision` | integer? | operativo | no |
| salida 200 | `revision` | integer | operativo | sí |
| salida 200 | `agregados` | integer | operativo | sí |
| salida 200 | `actualizados` | integer | operativo | sí |
| salida 200 | `no_redetectados` | integer | operativo | sí |
| salida 200 | `detectados` | integer | operativo | sí |
| salida 200 | `nombres.agregados[]` | string | codigo-fuente | sí |
| salida 200 | `nombres.actualizados[]` | string | codigo-fuente | sí |
| salida 200 | `nombres.no_redetectados[]` | string | codigo-fuente | sí |
| salida 409 | `error` | string | operativo | sí |

### `GET /api/audit`

Registro de auditoría.

Acceso: Sesión con el permiso «auditoria» (roles: admin, auditor).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `events[].id` | integer | operativo | sí |
| salida 200 | `events[].at` | string | operativo | sí |
| salida 200 | `events[].actor` | string | personal | sí |
| salida 200 | `events[].action` | string | operativo | sí |
| salida 200 | `events[].resource` | string | personal | sí |
| salida 200 | `events[].detail` | string | personal | sí |
| salida 200 | `env` | string | configuracion | sí |

### `GET /api/avisos`

Avisos de hallazgos críticos sin marcar como vistos.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `avisos[].evaluation_id` | string | operativo | sí |
| salida 200 | `avisos[].created` | string | operativo | sí |
| salida 200 | `avisos[].criticos` | integer | hallazgo | sí |
| salida 200 | `avisos[].nuevos` | integer | hallazgo | sí |
| salida 200 | `avisos[].prioridades.P0` | integer | hallazgo | sí |
| salida 200 | `avisos[].prioridades.P1` | integer | hallazgo | sí |
| salida 200 | `avisos[].prioridades.critica` | integer | hallazgo | sí |
| salida 200 | `avisos[].visto_por` | string? | personal | sí |
| salida 200 | `avisos[].visto` | string? | operativo | sí |
| salida 200 | `avisos[].canal` | string | operativo | sí |
| salida 200 | `avisos[].intentos` | integer | operativo | sí |
| salida 200 | `avisos[].canal_detalle` | string | operativo | sí |
| salida 200 | `avisos[].source_name` | string? | codigo-fuente | sí |
| salida 200 | `avisos[].branch` | string? | codigo-fuente | sí |
| salida 200 | `avisos[].repository_id` | string? | operativo | sí |

### `POST /api/avisos/{evaluacion}/visto`

Marcar como visto el aviso de hallazgos críticos de una evaluación.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `evaluation_id` | string | operativo | sí |
| salida 200 | `created` | string | operativo | sí |
| salida 200 | `criticos` | integer | hallazgo | sí |
| salida 200 | `nuevos` | integer | hallazgo | sí |
| salida 200 | `prioridades.P0` | integer | hallazgo | sí |
| salida 200 | `prioridades.P1` | integer | hallazgo | sí |
| salida 200 | `prioridades.critica` | integer | hallazgo | sí |
| salida 200 | `visto_por` | string? | personal | sí |
| salida 200 | `visto` | string? | operativo | sí |
| salida 200 | `canal` | string | operativo | sí |
| salida 200 | `intentos` | integer | operativo | sí |
| salida 200 | `canal_detalle` | string | operativo | sí |

### `GET /api/boveda`

Alias de la bóveda del entorno con su último test (nunca valores).

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (consulta) | `source_type` | string | operativo | no |
| salida 200 | `env` | string | configuracion | sí |
| salida 200 | `secretos[].alias` | string | configuracion | sí |
| salida 200 | `secretos[].kind` | string | configuracion | sí |
| salida 200 | `secretos[].env` | string | configuracion | sí |
| salida 200 | `secretos[].source_match` | string | configuracion | sí |
| salida 200 | `secretos[].created_at` | string | operativo | sí |
| salida 200 | `secretos[].rotated_at` | string? | operativo | sí |
| salida 200 | `secretos[].last_test` | string | operativo | sí |
| salida 503 | `error` | string | operativo | sí |

### `POST /api/boveda`

Definir o rotar un secreto de la bóveda (el valor no vuelve).

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `alias` | string | configuracion | sí |
| entrada (cuerpo) | `kind` | string | configuracion | sí |
| entrada (cuerpo) | `value` | string | credencial | sí |
| entrada (cuerpo) | `source_match` | string | configuracion | no |
| salida 200 | `alias` | string | configuracion | sí |
| salida 200 | `kind` | string | configuracion | sí |
| salida 200 | `env` | string | configuracion | sí |
| salida 200 | `source_match` | string | configuracion | sí |
| salida 200 | `created_at` | string | operativo | sí |
| salida 200 | `rotated_at` | string? | operativo | sí |
| salida 200 | `last_test` | string | operativo | sí |
| salida 503 | `error` | string | operativo | sí |

### `POST /api/boveda/{alias}/{valor}`

Probar o borrar un secreto de la bóveda.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `target` | string | codigo-fuente | sí |
| entrada (cuerpo) | `confirm` | string | operativo | sí |
| salida 200 | `alias` | string | configuracion | sí |
| salida 200 | `kind` | string | configuracion | sí |
| salida 200 | `env` | string | configuracion | sí |
| salida 200 | `source_match` | string | configuracion | sí |
| salida 200 | `created_at` | string | operativo | sí |
| salida 200 | `rotated_at` | string? | operativo | sí |
| salida 200 | `last_test` | string | operativo | sí |
| salida 200 | `borrado` | boolean | operativo | sí |
| salida 404 | `error` | string | operativo | sí |
| salida 503 | `error` | string | operativo | sí |

### `GET /api/catalog`

Catálogo: instituciones, productos, componentes y repositorios.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `nodes[].id` | string | operativo | sí |
| salida 200 | `nodes[].kind` | string | operativo | sí |
| salida 200 | `nodes[].parent_id` | string? | operativo | sí |
| salida 200 | `nodes[].name` | string | codigo-fuente | sí |
| salida 200 | `nodes[].created` | string | operativo | sí |
| salida 200 | `collections[].id` | string | operativo | sí |
| salida 200 | `collections[].name` | string | operativo | sí |
| salida 200 | `collections[].repositories[]` | string | operativo | sí |
| salida 200 | `production_branches.*` | string | codigo-fuente | no |

### `POST /api/catalog`

Agregar un nodo al catálogo.

Acceso: Sesión con el permiso «catalogo» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `kind` | string | operativo | sí |
| entrada (cuerpo) | `name` | string | codigo-fuente | sí |
| entrada (cuerpo) | `parent_id` | string? | operativo | no |
| salida 201 | `node.id` | string | operativo | sí |
| salida 201 | `node.kind` | string | operativo | sí |
| salida 201 | `node.parent_id` | string? | operativo | sí |
| salida 201 | `node.name` | string | codigo-fuente | sí |
| salida 201 | `node.created` | string | operativo | sí |

### `POST /api/catalog/collections`

Importar una colección de repositorios.

Acceso: Sesión con el permiso «catalogo» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `name` | string | operativo | sí |
| entrada (cuerpo) | `component` | string | operativo | sí |
| entrada (cuerpo) | `repositories[]` | string | codigo-fuente | sí |
| salida 200 | `id` | string | operativo | sí |

### `GET /api/controles/reglas`

Catálogo de reglas SAST con su estado efectivo.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (consulta) | `motor` | string | operativo | no |
| entrada (consulta) | `lenguaje` | string | operativo | no |
| entrada (consulta) | `owasp` | string | operativo | no |
| entrada (consulta) | `estado` | string | operativo | no |
| entrada (consulta) | `q` | string | operativo | no |
| entrada (consulta) | `limit` | integer | operativo | no |
| entrada (consulta) | `offset` | integer | operativo | no |
| salida 200 | `total` | integer | operativo | sí |
| salida 200 | `limit` | integer | operativo | sí |
| salida 200 | `offset` | integer | operativo | sí |
| salida 200 | `contadores.bloqueante` | integer | operativo | sí |
| salida 200 | `contadores.informativa` | integer | operativo | sí |
| salida 200 | `contadores.deshabilitada` | integer | operativo | sí |
| salida 200 | `contadores.heredada` | integer | operativo | sí |
| salida 200 | `reglas[].id` | string | operativo | sí |
| salida 200 | `reglas[].mensaje` | string | operativo | sí |
| salida 200 | `reglas[].motor` | string | operativo | sí |
| salida 200 | `reglas[].fuente` | string | operativo | sí |
| salida 200 | `reglas[].lenguaje[]` | string | operativo | sí |
| salida 200 | `reglas[].owasp[]` | string | operativo | sí |
| salida 200 | `reglas[].owasp_llm[]` | string | operativo | sí |
| salida 200 | `reglas[].cwe[]` | string | operativo | sí |
| salida 200 | `reglas[].severidad_original` | string? | operativo | sí |
| salida 200 | `reglas[].confianza` | string? | operativo | sí |
| salida 200 | `reglas[].taint` | boolean | operativo | sí |
| salida 200 | `reglas[].estado_defecto` | string? | configuracion | sí |
| salida 200 | `reglas[].omega_severidad` | string? | configuracion | sí |
| salida 200 | `reglas[].ruidosa` | boolean | operativo | sí |
| salida 200 | `reglas[].estado_efectivo` | string? | configuracion | sí |
| salida 200 | `reglas[].heredada` | boolean | operativo | sí |
| salida 200 | `reglas[].severidad_efectiva` | string? | configuracion | sí |
| salida 200 | `reglas[].override.estado` | string | configuracion | sí |
| salida 200 | `reglas[].override.severidad` | string? | configuracion | sí |
| salida 200 | `categorias[].codigo` | string | operativo | sí |
| salida 200 | `categorias[].nombre` | string? | operativo | sí |
| salida 200 | `categorias[].reglas` | integer | operativo | sí |
| salida 200 | `categorias[].override.estado` | string | configuracion | sí |
| salida 200 | `categorias[].override.severidad` | string? | configuracion | sí |
| salida 400 | `error` | string | operativo | sí |

### `PATCH /api/controles/reglas`

Cambiar el estado de una regla SAST o de una categoría OWASP.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `ambito` | string | operativo | sí |
| entrada (cuerpo) | `clave` | string | operativo | sí |
| entrada (cuerpo) | `estado` | string? | configuracion | sí |
| entrada (cuerpo) | `severidad` | string? | configuracion | no |
| salida 200 | `ambito` | string | operativo | sí |
| salida 200 | `clave` | string | operativo | sí |
| salida 200 | `antes` | string | operativo | sí |
| salida 200 | `despues` | string | operativo | sí |
| salida 400 | `error` | string | operativo | sí |

### `GET /api/curls`

Todas las pruebas curl, las variables del sistema y los avisos de la migración de variables.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `pruebas[].id` | string | operativo | sí |
| salida 200 | `pruebas[].objeto` | string | operativo | sí |
| salida 200 | `pruebas[].revision` | integer | operativo | sí |
| salida 200 | `pruebas[].creada` | string | operativo | sí |
| salida 200 | `pruebas[].creada_por` | string | personal | sí |
| salida 200 | `pruebas[].prueba.version` | integer | configuracion | sí |
| salida 200 | `pruebas[].prueba.nombre` | string | configuracion | sí |
| salida 200 | `pruebas[].prueba.descripcion` | string | configuracion | no |
| salida 200 | `pruebas[].prueba.hosts_permitidos[]` | string | configuracion | sí |
| salida 200 | `pruebas[].prueba.permitir_tls_inseguro` | boolean | configuracion | no |
| salida 200 | `pruebas[].prueba.severidad` | string | operativo | no |
| salida 200 | `pruebas[].prueba.bloqueante` | boolean | operativo | no |
| salida 200 | `pruebas[].prueba.error_cuenta_incumplimiento` | boolean | operativo | no |
| salida 200 | `pruebas[].prueba.variables.*` | string | configuracion | no |
| salida 200 | `pruebas[].prueba.catalogo[]` | string | configuracion | no |
| salida 200 | `pruebas[].prueba.pasos[].id` | string | operativo | sí |
| salida 200 | `pruebas[].prueba.pasos[].curl` | string | configuracion | sí |
| salida 200 | `pruebas[].prueba.pasos[].extraer[]` | object | configuracion | no |
| salida 200 | `pruebas[].prueba.pasos[].criterio` | object | configuracion | no |
| salida 200 | `pruebas[].prueba.pasos[].continuar_si_falla` | string | configuracion | no |
| salida 200 | `pruebas[].prueba.pasos[].limpieza` | boolean | configuracion | no |
| salida 200 | `pruebas[].secretos_requeridos[]` | string | operativo | sí |
| salida 200 | `variables_catalogo[]` | string | configuracion | sí |
| salida 200 | `avisos_migracion[]` | string | configuracion | sí |

### `GET /api/curls/ajustes`

Hosts permitidos globales de las pruebas curl.

Acceso: Sesión con el permiso «ajustes» (roles: admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `hosts_permitidos[]` | string | configuracion | sí |
| salida 200 | `secretos[]` | string | configuracion | sí |

### `POST /api/curls/ajustes`

Cambiar los hosts permitidos globales de las pruebas curl.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `hosts_permitidos[]` | string | configuracion | sí |
| entrada (cuerpo) | `confirmar_hosts_nuevos[]` | string | configuracion | sí |
| salida 200 | `hosts_permitidos[]` | string | configuracion | sí |
| salida 200 | `secretos[]` | string | configuracion | sí |

### `POST /api/curls/analizar`

Analizar un curl pegado, sin guardarlo ni ejecutarlo.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `texto` | string | credencial | sí |
| entrada (cuerpo) | `permitir_tls_inseguro` | boolean | configuracion | no |
| salida 200 | `pedidos[].metodo` | string | configuracion | sí |
| salida 200 | `pedidos[].url` | string | configuracion | sí |
| salida 200 | `pedidos[].cabeceras[][]` | string | configuracion | sí |
| salida 200 | `pedidos[].cuerpo.tipo` | string | configuracion | sí |
| salida 200 | `pedidos[].cuerpo.texto` | string | configuracion | sí |
| salida 200 | `curl_tapado` | string | configuracion | sí |
| salida 200 | `secretos_a_cargar[].nombre` | string | operativo | sí |
| salida 200 | `secretos_a_cargar[].origen` | string | operativo | sí |
| salida 200 | `advertencias[].opcion` | string | operativo | sí |
| salida 200 | `advertencias[].mensaje` | string | operativo | sí |
| salida 200 | `error.mensaje` | string | operativo | sí |
| salida 200 | `error.opcion` | string | operativo | sí |
| salida 200 | `error.posicion` | integer | operativo | sí |

### `GET /api/curls/plantillas`

Catálogo de pruebas curl listas para cargar.

Acceso: Sesión con el permiso «ajustes» (roles: admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `plantillas[].id` | string | configuracion | sí |
| salida 200 | `plantillas[].nombre` | string | configuracion | sí |
| salida 200 | `plantillas[].marcador` | string | configuracion | sí |
| salida 200 | `plantillas[].pruebas[].nombre` | string | configuracion | sí |
| salida 200 | `plantillas[].pruebas[].descripcion` | string | configuracion | sí |
| salida 200 | `plantillas[].pruebas[].severidad` | string | configuracion | sí |
| salida 200 | `plantillas[].pruebas[].pasos` | integer | configuracion | sí |
| salida 200 | `plantillas[].pruebas[].prueba.version` | integer | configuracion | sí |
| salida 200 | `plantillas[].pruebas[].prueba.nombre` | string | configuracion | sí |
| salida 200 | `plantillas[].pruebas[].prueba.descripcion` | string | configuracion | no |
| salida 200 | `plantillas[].pruebas[].prueba.hosts_permitidos[]` | string | configuracion | sí |
| salida 200 | `plantillas[].pruebas[].prueba.permitir_tls_inseguro` | boolean | configuracion | no |
| salida 200 | `plantillas[].pruebas[].prueba.severidad` | string | operativo | no |
| salida 200 | `plantillas[].pruebas[].prueba.bloqueante` | boolean | operativo | no |
| salida 200 | `plantillas[].pruebas[].prueba.error_cuenta_incumplimiento` | boolean | operativo | no |
| salida 200 | `plantillas[].pruebas[].prueba.variables.*` | string | configuracion | no |
| salida 200 | `plantillas[].pruebas[].prueba.catalogo[]` | string | configuracion | no |
| salida 200 | `plantillas[].pruebas[].prueba.pasos[].id` | string | operativo | sí |
| salida 200 | `plantillas[].pruebas[].prueba.pasos[].curl` | string | configuracion | sí |
| salida 200 | `plantillas[].pruebas[].prueba.pasos[].extraer[]` | object | configuracion | no |
| salida 200 | `plantillas[].pruebas[].prueba.pasos[].criterio` | object | configuracion | no |
| salida 200 | `plantillas[].pruebas[].prueba.pasos[].continuar_si_falla` | string | configuracion | no |
| salida 200 | `plantillas[].pruebas[].prueba.pasos[].limpieza` | boolean | configuracion | no |

### `GET /api/evaluations`

Evaluaciones.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (consulta) | `repository` | string | operativo | no |
| salida 200 | `evaluations[].id` | string | operativo | sí |
| salida 200 | `evaluations[].input_id` | string | operativo | sí |
| salida 200 | `evaluations[].priority` | string | operativo | sí |
| salida 200 | `evaluations[].state` | string | operativo | sí |
| salida 200 | `evaluations[].note` | string | operativo | sí |
| salida 200 | `evaluations[].created` | string | operativo | sí |
| salida 200 | `evaluations[].updated` | string | operativo | sí |
| salida 200 | `evaluations[].repository_id` | string? | operativo | sí |
| salida 200 | `evaluations[].repository` | string? | codigo-fuente | sí |
| salida 200 | `evaluations[].component` | string? | operativo | sí |
| salida 200 | `evaluations[].product` | string? | operativo | sí |
| salida 200 | `evaluations[].source_name` | string | codigo-fuente | sí |
| salida 200 | `evaluations[].branch` | string | codigo-fuente | sí |

### `POST /api/evaluations`

Crear una evaluación.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `input_id` | string | operativo | sí |
| entrada (cuerpo) | `priority` | string | operativo | sí |
| entrada (cuerpo) | `repository_id` | string? | operativo | no |
| entrada (cuerpo) | `source_name` | string | codigo-fuente | no |
| entrada (cuerpo) | `branch` | string | codigo-fuente | no |
| entrada (cuerpo) | `motors[]` | string | operativo | no |
| entrada (cuerpo) | `checks[]` | string | operativo | no |
| salida 201 | `id` | string | operativo | sí |
| salida 201 | `state` | string | operativo | sí |

### `GET /api/evaluations/{evaluacion}`

Detalle de una evaluación.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `id` | string | operativo | sí |
| salida 200 | `input_id` | string | operativo | sí |
| salida 200 | `priority` | string | operativo | sí |
| salida 200 | `state` | string | operativo | sí |
| salida 200 | `note` | string | operativo | sí |
| salida 200 | `created` | string | operativo | sí |
| salida 200 | `updated` | string | operativo | sí |
| salida 200 | `repository_id` | string? | operativo | sí |
| salida 200 | `repository` | string? | codigo-fuente | sí |
| salida 200 | `component` | string? | operativo | sí |
| salida 200 | `product` | string? | operativo | sí |
| salida 200 | `source_name` | string | codigo-fuente | sí |
| salida 200 | `branch` | string | codigo-fuente | sí |
| salida 200 | `artifacts[].motor` | string | operativo | sí |
| salida 200 | `artifacts[].sha256` | string | operativo | sí |
| salida 200 | `artifacts[].created` | string | operativo | sí |
| salida 200 | `motors[]` | string | operativo | sí |
| salida 200 | `checks[]` | string | operativo | sí |
| salida 200 | `dependencies.*[]` | string | operativo | no |
| salida 200 | `functions.*[]` | string | operativo | no |
| salida 200 | `tasks[].motor` | string | operativo | sí |
| salida 200 | `tasks[].stage` | string | operativo | sí |
| salida 200 | `tasks[].state` | string | operativo | sí |
| salida 200 | `tasks[].started` | string? | operativo | sí |
| salida 200 | `tasks[].finished` | string? | operativo | sí |
| salida 200 | `tasks[].detail` | string? | operativo | sí |
| salida 200 | `tasks[].exit_code` | integer? | operativo | sí |
| salida 200 | `tasks[].heartbeat` | string? | operativo | sí |
| salida 200 | `tasks[].job` | string? | operativo | sí |
| salida 200 | `tasks[].execution_details` | object? | operativo | sí |
| salida 200 | `tasks[].duration_s` | number? | operativo | sí |
| salida 200 | `revision.repository` | string | codigo-fuente | sí |
| salida 200 | `revision.revision` | string | codigo-fuente | sí |
| salida 200 | `revision.requested_ref` | string | codigo-fuente | sí |
| salida 200 | `requested_by` | string? | personal | sí |

### `GET /api/evaluations/{evaluacion}/artifacts/{motor}`

Evidencia cruda de un motor.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `(cuerpo)` | object | hallazgo | sí |

### `POST /api/evaluations/{evaluacion}/cancel`

Cancelar una evaluación.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `requested` | boolean | operativo | sí |
| salida 200 | `state` | string | operativo | sí |

### `GET /api/evaluations/{evaluacion}/curls`

Resultados de las pruebas curl de una evaluación.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `resultados[].prueba_id` | string | operativo | sí |
| salida 200 | `resultados[].paso` | string | operativo | sí |
| salida 200 | `resultados[].revision` | integer | operativo | sí |
| salida 200 | `resultados[].objeto` | string | operativo | sí |
| salida 200 | `resultados[].nombre` | string | configuracion | sí |
| salida 200 | `resultados[].veredicto` | string | operativo | sí |
| salida 200 | `resultados[].motivo` | string | hallazgo | sí |
| salida 200 | `resultados[].asercion` | string | hallazgo | sí |
| salida 200 | `resultados[].esperado` | string | personal | sí |
| salida 200 | `resultados[].obtenido` | string | personal | sí |
| salida 200 | `resultados[].inicio` | string | operativo | sí |
| salida 200 | `resultados[].duracion_ms` | integer | operativo | sí |
| salida 200 | `resultados[].captura_hash` | string | operativo | sí |
| salida 200 | `resultados[].severidad` | string | operativo | sí |
| salida 200 | `resultados[].bloqueante` | boolean | operativo | sí |
| salida 200 | `resultados[].error_cuenta` | boolean | operativo | sí |
| salida 200 | `resultados[].pasos[].prueba_id` | string | operativo | sí |
| salida 200 | `resultados[].pasos[].paso` | string | operativo | sí |
| salida 200 | `resultados[].pasos[].revision` | integer | operativo | sí |
| salida 200 | `resultados[].pasos[].objeto` | string | operativo | sí |
| salida 200 | `resultados[].pasos[].nombre` | string | configuracion | sí |
| salida 200 | `resultados[].pasos[].veredicto` | string | operativo | sí |
| salida 200 | `resultados[].pasos[].motivo` | string | hallazgo | sí |
| salida 200 | `resultados[].pasos[].asercion` | string | hallazgo | sí |
| salida 200 | `resultados[].pasos[].esperado` | string | personal | sí |
| salida 200 | `resultados[].pasos[].obtenido` | string | personal | sí |
| salida 200 | `resultados[].pasos[].inicio` | string | operativo | sí |
| salida 200 | `resultados[].pasos[].duracion_ms` | integer | operativo | sí |
| salida 200 | `resultados[].pasos[].captura_hash` | string | operativo | sí |
| salida 200 | `resultados[].pasos[].severidad` | string | operativo | sí |
| salida 200 | `resultados[].pasos[].bloqueante` | boolean | operativo | sí |
| salida 200 | `resultados[].pasos[].error_cuenta` | boolean | operativo | sí |

### `GET /api/evaluations/{evaluacion}/curls/{prueba}/captura.svg`

Captura SVG de una prueba curl de la evaluación.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

Sin campos de entrada ni de salida declarados.

### `GET /api/evaluations/{evaluacion}/dast`

Resultados de la validación dinámica (DAST) de la evaluación.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `evaluation_id` | string | operativo | sí |
| salida 200 | `resultados[].hallazgo` | string | hallazgo | sí |
| salida 200 | `resultados[].estado` | string | hallazgo | sí |
| salida 200 | `resultados[].motivo` | string | hallazgo | sí |
| salida 200 | `resultados[].metodo` | string | operativo | sí |
| salida 200 | `resultados[].ruta` | string | codigo-fuente | sí |
| salida 200 | `resultados[].estado_http` | integer? | hallazgo | sí |
| salida 200 | `resultados[].fragmento` | string | hallazgo | sí |
| salida 200 | `resultados[].imagen` | string | configuracion | sí |
| salida 200 | `resultados[].commit_sha` | string | codigo-fuente | sí |
| salida 200 | `resultados[].registrado_en` | string | operativo | sí |
| salida 200 | `resultados[].archivo` | string | codigo-fuente | sí |
| salida 200 | `resultados[].linea` | integer? | codigo-fuente | sí |
| salida 200 | `resultados[].regla` | string | hallazgo | sí |
| salida 200 | `total` | integer | hallazgo | sí |
| salida 200 | `resumen.*` | integer | hallazgo | no |
| salida 200 | `cobertura.con_veredicto` | integer | hallazgo | sí |
| salida 200 | `cobertura.aplicables` | integer | hallazgo | sí |
| salida 200 | `cobertura.pendientes` | integer | hallazgo | sí |
| salida 200 | `historial[].registrado_en` | string | operativo | sí |
| salida 200 | `historial[].origen` | string | operativo | sí |
| salida 200 | `historial[].actor` | string? | personal | sí |
| salida 200 | `historial[].sha256` | string | operativo | sí |
| salida 200 | `historial[].resumen.*` | integer | hallazgo | no |
| salida 200 | `historial[].total` | integer | hallazgo | sí |
| salida 200 | `historial[].cobertura.con_veredicto` | integer | hallazgo | sí |
| salida 200 | `historial[].cobertura.aplicables` | integer | hallazgo | sí |
| salida 200 | `historial[].cobertura.pendientes` | integer | hallazgo | sí |

### `POST /api/evaluations/{evaluacion}/dast`

Importar resultados DAST y registrar su procedencia.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `resultados[].hallazgo` | string | hallazgo | sí |
| entrada (cuerpo) | `resultados[].estado` | string | hallazgo | sí |
| entrada (cuerpo) | `resultados[].motivo` | string | hallazgo | no |
| entrada (cuerpo) | `resultados[].peticion.metodo` | string | operativo | no |
| entrada (cuerpo) | `resultados[].peticion.ruta` | string | codigo-fuente | no |
| entrada (cuerpo) | `resultados[].evidencia.estado_http` | integer | hallazgo | no |
| entrada (cuerpo) | `resultados[].evidencia.fragmento` | string | hallazgo | no |
| entrada (cuerpo) | `resultados[].imagen` | string | configuracion | no |
| entrada (cuerpo) | `resultados[].commit` | string | codigo-fuente | no |
| entrada (cuerpo) | `resultados[].archivo` | string | codigo-fuente | no |
| entrada (cuerpo) | `resultados[].linea` | integer | codigo-fuente | no |
| entrada (cuerpo) | `imagen` | string | configuracion | no |
| entrada (cuerpo) | `commit` | string | codigo-fuente | no |
| salida 200 | `evaluation_id` | string | operativo | sí |
| salida 200 | `total` | integer | hallazgo | sí |
| salida 200 | `resumen.*` | integer | hallazgo | no |
| salida 200 | `cobertura.con_veredicto` | integer | hallazgo | sí |
| salida 200 | `cobertura.aplicables` | integer | hallazgo | sí |
| salida 200 | `cobertura.pendientes` | integer | hallazgo | sí |

### `GET /api/evaluations/{evaluacion}/defectdojo`

Envíos a DefectDojo de la evaluación y datos que faltan.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `sends[].id` | integer | operativo | sí |
| salida 200 | `sends[].evaluation_id` | string | operativo | sí |
| salida 200 | `sends[].state` | string | operativo | sí |
| salida 200 | `sends[].findings` | integer | hallazgo | sí |
| salida 200 | `sends[].detail` | string | operativo | sí |
| salida 200 | `sends[].requested_by` | string | personal | sí |
| salida 200 | `sends[].created` | string | operativo | sí |
| salida 200 | `sends[].test_id` | integer? | operativo | sí |
| salida 200 | `faltantes[]` | string | operativo | sí |

### `POST /api/evaluations/{evaluacion}/defectdojo`

Enviar los hallazgos de la evaluación a DefectDojo.

Acceso: Sesión con el permiso «aprobar» (roles: revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `state` | string | operativo | sí |
| salida 200 | `findings` | integer | hallazgo | sí |
| salida 200 | `detail` | string | operativo | sí |
| salida 200 | `test_id` | integer? | operativo | sí |
| salida 409 | `error` | string | operativo | sí |

### `GET /api/evaluations/{evaluacion}/defectdojo/resumen`

Vista previa de lo que se enviaría a DefectDojo.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `destino` | string | configuracion | sí |
| salida 200 | `modo` | string | configuracion | sí |
| salida 200 | `tipo_producto` | string | configuracion | sí |
| salida 200 | `producto` | string | operativo | sí |
| salida 200 | `engagement` | string | operativo | sí |
| salida 200 | `test` | string | operativo | sí |
| salida 200 | `rama` | string | codigo-fuente | sí |
| salida 200 | `commit` | string | codigo-fuente | sí |
| salida 200 | `url_repositorio` | string | codigo-fuente | sí |
| salida 200 | `version` | string | codigo-fuente | sí |
| salida 200 | `build_id` | string | operativo | sí |
| salida 200 | `fecha_escaneo` | string | operativo | sí |
| salida 200 | `ambiente` | string | configuracion | sí |
| salida 200 | `detectado_por` | string | operativo | sí |
| salida 200 | `hallazgos` | integer | hallazgo | sí |
| salida 200 | `severidad_minima` | string | configuracion | sí |
| salida 200 | `cerrar_anteriores` | boolean | configuracion | sí |
| salida 200 | `faltantes[]` | string | operativo | sí |
| salida 409 | `error` | string | operativo | sí |

### `POST /api/evaluations/{evaluacion}/delete`

Eliminar una evaluación finalizada.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `confirm` | boolean | operativo | sí |
| salida 200 | `deleted` | boolean | operativo | sí |
| salida 200 | `cleanup_pending` | boolean | operativo | sí |
| salida 409 | `error` | string | operativo | sí |

### `GET /api/evaluations/{evaluacion}/gate`

Resultado de la compuerta para el pipeline.

Acceso: Token de CI del repositorio, o sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `evaluation_id` | string | operativo | sí |
| salida 200 | `status` | string | operativo | sí |
| salida 200 | `controls[].evaluation_id` | string | operativo | sí |
| salida 200 | `controls[].engine` | string | operativo | sí |
| salida 200 | `controls[].variant` | string | operativo | sí |
| salida 200 | `controls[].blocking` | boolean | configuracion | sí |
| salida 200 | `controls[].status` | string | operativo | sí |
| salida 200 | `controls[].complete` | boolean | operativo | sí |
| salida 200 | `controls[].findings` | integer | hallazgo | sí |
| salida 200 | `controls[].first_finding` | string? | hallazgo | sí |
| salida 200 | `blocking_failures[].evaluation_id` | string | operativo | sí |
| salida 200 | `blocking_failures[].engine` | string | operativo | sí |
| salida 200 | `blocking_failures[].variant` | string | operativo | sí |
| salida 200 | `blocking_failures[].blocking` | boolean | configuracion | sí |
| salida 200 | `blocking_failures[].status` | string | operativo | sí |
| salida 200 | `blocking_failures[].complete` | boolean | operativo | sí |
| salida 200 | `blocking_failures[].findings` | integer | hallazgo | sí |
| salida 200 | `blocking_failures[].first_finding` | string? | hallazgo | sí |
| salida 200 | `incomplete_controls[].evaluation_id` | string | operativo | sí |
| salida 200 | `incomplete_controls[].engine` | string | operativo | sí |
| salida 200 | `incomplete_controls[].variant` | string | operativo | sí |
| salida 200 | `incomplete_controls[].blocking` | boolean | configuracion | sí |
| salida 200 | `incomplete_controls[].status` | string | operativo | sí |
| salida 200 | `incomplete_controls[].complete` | boolean | operativo | sí |
| salida 200 | `incomplete_controls[].findings` | integer | hallazgo | sí |
| salida 200 | `incomplete_controls[].first_finding` | string? | hallazgo | sí |
| salida 200 | `report_url` | string | operativo | sí |

### `GET /api/evaluations/{evaluacion}/normalized`

Hallazgos normalizados y priorizados.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `id` | string | operativo | sí |
| salida 200 | `created` | string | operativo | sí |
| salida 200 | `state` | string | operativo | sí |
| salida 200 | `artefactos_completos` | boolean | operativo | sí |
| salida 200 | `curls_no_ejecutadas` | integer | operativo | sí |
| salida 200 | `dast_motor` | object? | hallazgo | sí |
| salida 200 | `status` | string | operativo | sí |
| salida 200 | `context` | object? | operativo | sí |
| salida 200 | `branch` | string | codigo-fuente | sí |
| salida 200 | `source_name` | string | codigo-fuente | sí |
| salida 200 | `engines[]` | string | operativo | sí |
| salida 200 | `not_evaluated[]` | string | operativo | sí |
| salida 200 | `artifacts[].motor` | string | operativo | sí |
| salida 200 | `artifacts[].sha256` | string | operativo | sí |
| salida 200 | `artifacts[].created` | string | operativo | sí |
| salida 200 | `coverage.*.motores[]` | string | operativo | sí |
| salida 200 | `coverage.*.estado` | string | operativo | sí |
| salida 200 | `findings[].id` | string | hallazgo | sí |
| salida 200 | `findings[].engine` | string | operativo | sí |
| salida 200 | `findings[].capability` | string | operativo | sí |
| salida 200 | `findings[].rule` | string | hallazgo | sí |
| salida 200 | `findings[].message` | string | hallazgo | sí |
| salida 200 | `findings[].severity` | string | hallazgo | sí |
| salida 200 | `findings[].priority` | string | hallazgo | sí |
| salida 200 | `findings[].path` | string | codigo-fuente | sí |
| salida 200 | `findings[].line` | integer? | codigo-fuente | sí |
| salida 200 | `findings[].framework` | string | operativo | no |
| salida 200 | `findings[].remediation` | string | hallazgo | no |
| salida 200 | `findings[].cve` | string | hallazgo | no |
| salida 200 | `findings[].package` | string | codigo-fuente | no |
| salida 200 | `findings[].installed` | string | codigo-fuente | no |
| salida 200 | `findings[].fixed` | string | codigo-fuente | no |
| salida 200 | `findings[].description` | string | hallazgo | no |
| salida 200 | `findings[].references[]` | string | hallazgo | no |
| salida 200 | `findings[].excepcion` | object? | hallazgo | no |
| salida 200 | `findings[].en_kev` | boolean | hallazgo | no |
| salida 200 | `findings[].kev_fecha` | string? | hallazgo | no |
| salida 200 | `findings[].ransomware` | boolean | hallazgo | no |
| salida 200 | `findings[].epss` | number? | hallazgo | no |
| salida 200 | `findings[].epss_percentil` | number? | hallazgo | no |
| salida 200 | `findings[].nuevo` | boolean | operativo | no |
| salida 200 | `findings[].regla_bloqueante` | boolean | operativo | no |
| salida 200 | `findings[].estado_regla` | string | operativo | no |
| salida 200 | `findings[].detectado` | string | operativo | no |
| salida 200 | `findings[].due_days` | integer? | hallazgo | no |
| salida 200 | `findings[].vence` | string? | operativo | no |
| salida 200 | `findings[].plazo_estado` | string? | operativo | no |
| salida 200 | `findings[].resuelto` | string? | operativo | no |
| salida 200 | `priority_counts.*` | integer | hallazgo | no |
| salida 200 | `risk_level` | string | hallazgo | sí |
| salida 200 | `risk_reason` | string | hallazgo | sí |
| salida 200 | `intelligence.enabled` | boolean | configuracion | sí |
| salida 200 | `intelligence.kev` | object? | configuracion | sí |
| salida 200 | `intelligence.epss` | object? | configuracion | sí |
| salida 200 | `intelligence.umbral_epss` | number | configuracion | no |
| salida 200 | `intelligence.fuentes.*` | string | configuracion | no |
| salida 200 | `previous_evaluation` | boolean | operativo | sí |
| salida 200 | `source_type` | string | operativo | sí |
| salida 200 | `secret_alias_used` | string? | configuracion | sí |
| salida 200 | `commit` | string? | codigo-fuente | sí |
| salida 200 | `source_sha256` | string? | codigo-fuente | sí |
| salida 200 | `tools[].motor` | string | operativo | sí |
| salida 200 | `tools[].label` | string | operativo | sí |
| salida 200 | `tools[].capabilities[]` | string | operativo | sí |
| salida 200 | `tools[].image` | string | configuracion | sí |
| salida 200 | `tools[].estado` | string | operativo | sí |
| salida 200 | `tools[].bases` | string | configuracion | sí |
| salida 200 | `new_findings` | integer | hallazgo | sí |
| salida 200 | `plazos.vencido` | integer | hallazgo | sí |
| salida 200 | `plazos.por_vencer` | integer | hallazgo | sí |
| salida 200 | `plazos.en_plazo` | integer | hallazgo | sí |
| salida 200 | `plazos.resuelto` | integer | hallazgo | sí |
| salida 200 | `plazos.exceptuado` | integer | hallazgo | sí |
| salida 200 | `metricas.resueltos` | integer | hallazgo | sí |
| salida 200 | `metricas.mediana_dias_resolucion` | number? | hallazgo | sí |
| salida 200 | `metricas.resolucion_por_prioridad.*.resueltos` | integer | hallazgo | sí |
| salida 200 | `metricas.resolucion_por_prioridad.*.mediana_dias` | number? | hallazgo | sí |
| salida 200 | `metricas.abiertos` | integer | hallazgo | sí |
| salida 200 | `metricas.abiertos_por_severidad.*` | integer | hallazgo | no |
| salida 200 | `metricas.plazos.*` | integer | hallazgo | no |
| salida 200 | `metricas.tendencia[].fecha` | string | operativo | sí |
| salida 200 | `metricas.tendencia[].abiertos` | integer | hallazgo | sí |
| salida 200 | `reglas_deshabilitadas.*` | integer | operativo | no |
| salida 200 | `findings_count` | integer | hallazgo | sí |
| salida 200 | `components_count` | integer | operativo | sí |
| salida 200 | `limitations[]` | string | operativo | sí |

### `GET /api/evaluations/{evaluacion}/opa`

Decisión del gate OPA (policies/omega_gate.rego) para una evaluación.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (consulta) | `fail_on` | string | operativo | no |
| salida 200 | `evaluation_id` | string | operativo | sí |
| salida 200 | `fail_on` | string | operativo | sí |
| salida 200 | `exit_code` | integer | operativo | sí |
| salida 200 | `deny[]` | string | operativo | sí |
| salida 404 | `error` | string | operativo | sí |

### `GET /api/evaluations/{evaluacion}/report-versions`

Versiones de informe de una evaluación.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `reports[].id` | string | operativo | sí |
| salida 200 | `reports[].evaluation_id` | string | operativo | sí |
| salida 200 | `reports[].kind` | string | operativo | sí |
| salida 200 | `reports[].title` | string | operativo | sí |
| salida 200 | `reports[].version` | integer | operativo | sí |
| salida 200 | `reports[].state` | string | operativo | sí |
| salida 200 | `reports[].partial` | boolean | operativo | sí |
| salida 200 | `reports[].sha256` | string | operativo | sí |
| salida 200 | `reports[].created_by` | string | personal | sí |
| salida 200 | `reports[].created` | string | operativo | sí |
| salida 200 | `reports[].submitted_by` | string? | personal | sí |
| salida 200 | `reports[].submitted` | string? | operativo | sí |
| salida 200 | `reports[].reviewed_by` | string? | personal | sí |
| salida 200 | `reports[].reviewed` | string? | operativo | sí |
| salida 200 | `reports[].justification` | string | operativo | sí |
| salida 200 | `reports[].published_by` | string? | personal | sí |
| salida 200 | `reports[].published` | string? | operativo | sí |

### `GET /api/evaluations/{evaluacion}/reports/{informe}`

Informe de la evaluación en HTML, PDF o JSON.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (consulta) | `format` | string | operativo | no |
| entrada (consulta) | `download` | string | operativo | no |
| salida 200 | `id` | string | operativo | sí |
| salida 200 | `created` | string | operativo | sí |
| salida 200 | `state` | string | operativo | sí |
| salida 200 | `artefactos_completos` | boolean | operativo | sí |
| salida 200 | `curls_no_ejecutadas` | integer | operativo | sí |
| salida 200 | `dast_motor` | object? | hallazgo | sí |
| salida 200 | `status` | string | operativo | sí |
| salida 200 | `context` | object? | operativo | sí |
| salida 200 | `branch` | string | codigo-fuente | sí |
| salida 200 | `source_name` | string | codigo-fuente | sí |
| salida 200 | `engines[]` | string | operativo | sí |
| salida 200 | `not_evaluated[]` | string | operativo | sí |
| salida 200 | `artifacts[].motor` | string | operativo | sí |
| salida 200 | `artifacts[].sha256` | string | operativo | sí |
| salida 200 | `artifacts[].created` | string | operativo | sí |
| salida 200 | `coverage.*.motores[]` | string | operativo | sí |
| salida 200 | `coverage.*.estado` | string | operativo | sí |
| salida 200 | `findings[].id` | string | hallazgo | sí |
| salida 200 | `findings[].engine` | string | operativo | sí |
| salida 200 | `findings[].capability` | string | operativo | sí |
| salida 200 | `findings[].rule` | string | hallazgo | sí |
| salida 200 | `findings[].message` | string | hallazgo | sí |
| salida 200 | `findings[].severity` | string | hallazgo | sí |
| salida 200 | `findings[].priority` | string | hallazgo | sí |
| salida 200 | `findings[].path` | string | codigo-fuente | sí |
| salida 200 | `findings[].line` | integer? | codigo-fuente | sí |
| salida 200 | `findings[].framework` | string | operativo | no |
| salida 200 | `findings[].remediation` | string | hallazgo | no |
| salida 200 | `findings[].cve` | string | hallazgo | no |
| salida 200 | `findings[].package` | string | codigo-fuente | no |
| salida 200 | `findings[].installed` | string | codigo-fuente | no |
| salida 200 | `findings[].fixed` | string | codigo-fuente | no |
| salida 200 | `findings[].description` | string | hallazgo | no |
| salida 200 | `findings[].references[]` | string | hallazgo | no |
| salida 200 | `findings[].excepcion` | object? | hallazgo | no |
| salida 200 | `findings[].en_kev` | boolean | hallazgo | no |
| salida 200 | `findings[].kev_fecha` | string? | hallazgo | no |
| salida 200 | `findings[].ransomware` | boolean | hallazgo | no |
| salida 200 | `findings[].epss` | number? | hallazgo | no |
| salida 200 | `findings[].epss_percentil` | number? | hallazgo | no |
| salida 200 | `findings[].nuevo` | boolean | operativo | no |
| salida 200 | `findings[].regla_bloqueante` | boolean | operativo | no |
| salida 200 | `findings[].estado_regla` | string | operativo | no |
| salida 200 | `findings[].detectado` | string | operativo | no |
| salida 200 | `findings[].due_days` | integer? | hallazgo | no |
| salida 200 | `findings[].vence` | string? | operativo | no |
| salida 200 | `findings[].plazo_estado` | string? | operativo | no |
| salida 200 | `findings[].resuelto` | string? | operativo | no |
| salida 200 | `priority_counts.*` | integer | hallazgo | no |
| salida 200 | `risk_level` | string | hallazgo | sí |
| salida 200 | `risk_reason` | string | hallazgo | sí |
| salida 200 | `intelligence.enabled` | boolean | configuracion | sí |
| salida 200 | `intelligence.kev` | object? | configuracion | sí |
| salida 200 | `intelligence.epss` | object? | configuracion | sí |
| salida 200 | `intelligence.umbral_epss` | number | configuracion | no |
| salida 200 | `intelligence.fuentes.*` | string | configuracion | no |
| salida 200 | `previous_evaluation` | boolean | operativo | sí |
| salida 200 | `source_type` | string | operativo | sí |
| salida 200 | `secret_alias_used` | string? | configuracion | sí |
| salida 200 | `commit` | string? | codigo-fuente | sí |
| salida 200 | `source_sha256` | string? | codigo-fuente | sí |
| salida 200 | `tools[].motor` | string | operativo | sí |
| salida 200 | `tools[].label` | string | operativo | sí |
| salida 200 | `tools[].capabilities[]` | string | operativo | sí |
| salida 200 | `tools[].image` | string | configuracion | sí |
| salida 200 | `tools[].estado` | string | operativo | sí |
| salida 200 | `tools[].bases` | string | configuracion | sí |
| salida 200 | `new_findings` | integer | hallazgo | sí |
| salida 200 | `plazos.vencido` | integer | hallazgo | sí |
| salida 200 | `plazos.por_vencer` | integer | hallazgo | sí |
| salida 200 | `plazos.en_plazo` | integer | hallazgo | sí |
| salida 200 | `plazos.resuelto` | integer | hallazgo | sí |
| salida 200 | `plazos.exceptuado` | integer | hallazgo | sí |
| salida 200 | `metricas.resueltos` | integer | hallazgo | sí |
| salida 200 | `metricas.mediana_dias_resolucion` | number? | hallazgo | sí |
| salida 200 | `metricas.resolucion_por_prioridad.*.resueltos` | integer | hallazgo | sí |
| salida 200 | `metricas.resolucion_por_prioridad.*.mediana_dias` | number? | hallazgo | sí |
| salida 200 | `metricas.abiertos` | integer | hallazgo | sí |
| salida 200 | `metricas.abiertos_por_severidad.*` | integer | hallazgo | no |
| salida 200 | `metricas.plazos.*` | integer | hallazgo | no |
| salida 200 | `metricas.tendencia[].fecha` | string | operativo | sí |
| salida 200 | `metricas.tendencia[].abiertos` | integer | hallazgo | sí |
| salida 200 | `reglas_deshabilitadas.*` | integer | operativo | no |
| salida 200 | `findings_count` | integer | hallazgo | sí |
| salida 200 | `components_count` | integer | operativo | sí |
| salida 200 | `limitations[]` | string | operativo | sí |
| salida 200 | `report_type` | string | operativo | sí |
| salida 200 | `generated_at` | string | operativo | sí |
| salida 200 | `summary.evaluaciones` | integer | operativo | sí |
| salida 200 | `summary.hallazgos_observados` | integer | hallazgo | sí |
| salida 200 | `summary.componentes_inventariados` | integer | operativo | sí |
| salida 200 | `summary.motores_con_evidencia` | integer | operativo | sí |
| salida 200 | `summary.motores_no_evaluados[]` | string | operativo | sí |
| salida 200 | `summary.mensaje` | string | operativo | sí |
| salida 200 | `summary.veredicto` | string | hallazgo | sí |
| salida 200 | `summary.decision` | string | hallazgo | sí |
| salida 200 | `summary.riesgo` | string | hallazgo | sí |
| salida 200 | `summary.motivo_riesgo` | string | hallazgo | sí |
| salida 200 | `summary.severidades.*` | integer | hallazgo | no |
| salida 200 | `summary.temas[].tema` | string | hallazgo | sí |
| salida 200 | `summary.temas[].prioridad` | string | hallazgo | sí |
| salida 200 | `summary.temas[].hallazgos` | integer | hallazgo | sí |
| salida 200 | `summary.plazos.vencido` | integer | hallazgo | sí |
| salida 200 | `summary.plazos.por_vencer` | integer | hallazgo | sí |
| salida 200 | `summary.plazos.en_plazo` | integer | hallazgo | sí |
| salida 200 | `summary.plazos.resuelto` | integer | hallazgo | sí |
| salida 200 | `summary.plazos.exceptuado` | integer | hallazgo | sí |
| salida 200 | `summary.metricas.resueltos` | integer | hallazgo | sí |
| salida 200 | `summary.metricas.mediana_dias_resolucion` | number? | hallazgo | sí |
| salida 200 | `summary.metricas.resolucion_por_prioridad.*.resueltos` | integer | hallazgo | sí |
| salida 200 | `summary.metricas.resolucion_por_prioridad.*.mediana_dias` | number? | hallazgo | sí |
| salida 200 | `summary.metricas.abiertos` | integer | hallazgo | sí |
| salida 200 | `summary.metricas.abiertos_por_severidad.*` | integer | hallazgo | no |
| salida 200 | `summary.metricas.plazos.*` | integer | hallazgo | no |
| salida 200 | `summary.metricas.tendencia[].fecha` | string | operativo | sí |
| salida 200 | `summary.metricas.tendencia[].abiertos` | integer | hallazgo | sí |
| salida 200 | `fragmentos.*.lineas[][]` | cualquiera | codigo-fuente | sí |
| salida 200 | `fragmentos.*.marcada` | integer | codigo-fuente | sí |
| salida 200 | `fragmentos.*.archivo` | string | codigo-fuente | sí |
| salida 200 | `curls[].prueba_id` | string | operativo | sí |
| salida 200 | `curls[].paso` | string | operativo | sí |
| salida 200 | `curls[].revision` | integer | operativo | sí |
| salida 200 | `curls[].objeto` | string | operativo | sí |
| salida 200 | `curls[].nombre` | string | configuracion | sí |
| salida 200 | `curls[].veredicto` | string | operativo | sí |
| salida 200 | `curls[].motivo` | string | hallazgo | sí |
| salida 200 | `curls[].asercion` | string | hallazgo | sí |
| salida 200 | `curls[].esperado` | string | personal | sí |
| salida 200 | `curls[].obtenido` | string | personal | sí |
| salida 200 | `curls[].inicio` | string | operativo | sí |
| salida 200 | `curls[].duracion_ms` | integer | operativo | sí |
| salida 200 | `curls[].captura_hash` | string | operativo | sí |
| salida 200 | `curls[].severidad` | string | operativo | sí |
| salida 200 | `curls[].bloqueante` | boolean | operativo | sí |
| salida 200 | `curls[].error_cuenta` | boolean | operativo | sí |
| salida 200 | `curls[].pasos[].prueba_id` | string | operativo | sí |
| salida 200 | `curls[].pasos[].paso` | string | operativo | sí |
| salida 200 | `curls[].pasos[].revision` | integer | operativo | sí |
| salida 200 | `curls[].pasos[].objeto` | string | operativo | sí |
| salida 200 | `curls[].pasos[].nombre` | string | configuracion | sí |
| salida 200 | `curls[].pasos[].veredicto` | string | operativo | sí |
| salida 200 | `curls[].pasos[].motivo` | string | hallazgo | sí |
| salida 200 | `curls[].pasos[].asercion` | string | hallazgo | sí |
| salida 200 | `curls[].pasos[].esperado` | string | personal | sí |
| salida 200 | `curls[].pasos[].obtenido` | string | personal | sí |
| salida 200 | `curls[].pasos[].inicio` | string | operativo | sí |
| salida 200 | `curls[].pasos[].duracion_ms` | integer | operativo | sí |
| salida 200 | `curls[].pasos[].captura_hash` | string | operativo | sí |
| salida 200 | `curls[].pasos[].severidad` | string | operativo | sí |
| salida 200 | `curls[].pasos[].bloqueante` | boolean | operativo | sí |
| salida 200 | `curls[].pasos[].error_cuenta` | boolean | operativo | sí |
| salida 200 | `openapi_document` | object | codigo-fuente | no |
| salida 200 | `alcance_datos.operaciones` | integer | operativo | sí |
| salida 200 | `alcance_datos.con_datos` | integer | operativo | sí |
| salida 200 | `alcance_datos.con_diferencias` | integer | operativo | sí |
| salida 200 | `source_inventory.fields[]` | object | codigo-fuente | no |
| salida 200 | `source_inventory.parts[].id` | string | operativo | sí |
| salida 200 | `source_inventory.parts[].carpeta` | string | codigo-fuente | sí |
| salida 200 | `source_inventory.parts[].lenguaje` | string | operativo | sí |
| salida 200 | `source_inventory.parts[].tipo` | string | operativo | sí |
| salida 200 | `source_inventory.parts[].nombre` | string | codigo-fuente | sí |
| salida 200 | `source_inventory.parts[].produccion` | boolean | operativo | sí |
| salida 200 | `source_inventory.endpoints[]` | object | codigo-fuente | no |
| salida 200 | `source_inventory.skipped` | integer | operativo | no |
| salida 200 | `source_inventory.hygiene[][]` | string | codigo-fuente | no |
| salida 200 | `source_inventory.destinations[]` | object | codigo-fuente | no |
| salida 200 | `source_inventory.crypto_files[]` | object | codigo-fuente | no |
| salida 200 | `actions[].finding_id` | string | hallazgo | sí |
| salida 200 | `actions[].rule` | string | hallazgo | sí |
| salida 200 | `actions[].location` | string | codigo-fuente | sí |
| salida 200 | `actions[].line` | integer? | codigo-fuente | sí |
| salida 200 | `actions[].severity` | string | hallazgo | sí |
| salida 200 | `actions[].priority` | string | hallazgo | sí |
| salida 200 | `actions[].title` | string | hallazgo | sí |
| salida 200 | `actions[].group` | string | hallazgo | sí |
| salida 200 | `actions[].treatment` | string | hallazgo | sí |
| salida 200 | `actions[].due_days` | integer? | hallazgo | sí |
| salida 200 | `actions[].detected` | string? | operativo | no |
| salida 200 | `actions[].due` | string? | operativo | no |
| salida 200 | `actions[].due_state` | string? | operativo | no |
| salida 200 | `actions[].resolved` | string? | operativo | no |

### `POST /api/evaluations/{evaluacion}/reports/{informe}/drafts`

Congelar una versión del informe como borrador.

Acceso: Sesión con el permiso «borrador» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 201 | `id` | string | operativo | sí |
| salida 201 | `evaluation_id` | string | operativo | sí |
| salida 201 | `kind` | string | operativo | sí |
| salida 201 | `title` | string | operativo | sí |
| salida 201 | `version` | integer | operativo | sí |
| salida 201 | `state` | string | operativo | sí |
| salida 201 | `partial` | boolean | operativo | sí |
| salida 201 | `sha256` | string | operativo | sí |
| salida 201 | `created_by` | string | personal | sí |
| salida 201 | `created` | string | operativo | sí |
| salida 201 | `submitted_by` | string? | personal | sí |
| salida 201 | `submitted` | string? | operativo | sí |
| salida 201 | `reviewed_by` | string? | personal | sí |
| salida 201 | `reviewed` | string? | operativo | sí |
| salida 201 | `justification` | string | operativo | sí |
| salida 201 | `published_by` | string? | personal | sí |
| salida 201 | `published` | string? | operativo | sí |
| salida 409 | `error` | string | operativo | sí |

### `GET /api/evaluations/{evaluacion}/runtime-contract`

Contrato de ejecución y procedencia de la evaluación.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `schema` | string | operativo | sí |
| salida 200 | `evaluation` | string | operativo | sí |
| salida 200 | `product` | string? | operativo | sí |
| salida 200 | `component` | string? | operativo | sí |
| salida 200 | `branch` | string | codigo-fuente | sí |
| salida 200 | `repository` | string? | codigo-fuente | sí |
| salida 200 | `commit` | string? | codigo-fuente | sí |
| salida 200 | `state` | string | operativo | sí |
| salida 200 | `artifacts[].motor` | string | operativo | sí |
| salida 200 | `artifacts[].sha256` | string | operativo | sí |
| salida 200 | `artifacts[].created` | string | operativo | sí |

### `GET /api/objetos/{repositorio}/curls`

Pruebas curl de un objeto evaluado.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `pruebas[].id` | string | operativo | sí |
| salida 200 | `pruebas[].objeto` | string | operativo | sí |
| salida 200 | `pruebas[].revision` | integer | operativo | sí |
| salida 200 | `pruebas[].creada` | string | operativo | sí |
| salida 200 | `pruebas[].creada_por` | string | personal | sí |
| salida 200 | `pruebas[].prueba.version` | integer | configuracion | sí |
| salida 200 | `pruebas[].prueba.nombre` | string | configuracion | sí |
| salida 200 | `pruebas[].prueba.descripcion` | string | configuracion | no |
| salida 200 | `pruebas[].prueba.hosts_permitidos[]` | string | configuracion | sí |
| salida 200 | `pruebas[].prueba.permitir_tls_inseguro` | boolean | configuracion | no |
| salida 200 | `pruebas[].prueba.severidad` | string | operativo | no |
| salida 200 | `pruebas[].prueba.bloqueante` | boolean | operativo | no |
| salida 200 | `pruebas[].prueba.error_cuenta_incumplimiento` | boolean | operativo | no |
| salida 200 | `pruebas[].prueba.variables.*` | string | configuracion | no |
| salida 200 | `pruebas[].prueba.catalogo[]` | string | configuracion | no |
| salida 200 | `pruebas[].prueba.pasos[].id` | string | operativo | sí |
| salida 200 | `pruebas[].prueba.pasos[].curl` | string | configuracion | sí |
| salida 200 | `pruebas[].prueba.pasos[].extraer[]` | object | configuracion | no |
| salida 200 | `pruebas[].prueba.pasos[].criterio` | object | configuracion | no |
| salida 200 | `pruebas[].prueba.pasos[].continuar_si_falla` | string | configuracion | no |
| salida 200 | `pruebas[].prueba.pasos[].limpieza` | boolean | configuracion | no |
| salida 200 | `pruebas[].secretos_requeridos[]` | string | operativo | sí |

### `POST /api/objetos/{repositorio}/curls`

Crear una prueba curl.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `prueba.version` | integer | configuracion | sí |
| entrada (cuerpo) | `prueba.nombre` | string | configuracion | sí |
| entrada (cuerpo) | `prueba.descripcion` | string | configuracion | no |
| entrada (cuerpo) | `prueba.hosts_permitidos[]` | string | configuracion | sí |
| entrada (cuerpo) | `prueba.permitir_tls_inseguro` | boolean | configuracion | no |
| entrada (cuerpo) | `prueba.severidad` | string | operativo | no |
| entrada (cuerpo) | `prueba.bloqueante` | boolean | operativo | no |
| entrada (cuerpo) | `prueba.error_cuenta_incumplimiento` | boolean | operativo | no |
| entrada (cuerpo) | `prueba.variables.*` | string | configuracion | no |
| entrada (cuerpo) | `prueba.catalogo[]` | string | configuracion | no |
| entrada (cuerpo) | `prueba.pasos[].id` | string | operativo | sí |
| entrada (cuerpo) | `prueba.pasos[].curl` | string | credencial | sí |
| entrada (cuerpo) | `prueba.pasos[].extraer[]` | object | configuracion | no |
| entrada (cuerpo) | `prueba.pasos[].criterio` | object | configuracion | no |
| entrada (cuerpo) | `prueba.pasos[].continuar_si_falla` | string | configuracion | no |
| entrada (cuerpo) | `prueba.pasos[].limpieza` | boolean | configuracion | no |
| salida 201 | `id` | string | operativo | sí |
| salida 201 | `objeto` | string | operativo | sí |
| salida 201 | `revision` | integer | operativo | sí |
| salida 201 | `creada` | string | operativo | sí |
| salida 201 | `creada_por` | string | personal | sí |
| salida 201 | `prueba.version` | integer | configuracion | sí |
| salida 201 | `prueba.nombre` | string | configuracion | sí |
| salida 201 | `prueba.descripcion` | string | configuracion | no |
| salida 201 | `prueba.hosts_permitidos[]` | string | configuracion | sí |
| salida 201 | `prueba.permitir_tls_inseguro` | boolean | configuracion | no |
| salida 201 | `prueba.severidad` | string | operativo | no |
| salida 201 | `prueba.bloqueante` | boolean | operativo | no |
| salida 201 | `prueba.error_cuenta_incumplimiento` | boolean | operativo | no |
| salida 201 | `prueba.variables.*` | string | configuracion | no |
| salida 201 | `prueba.catalogo[]` | string | configuracion | no |
| salida 201 | `prueba.pasos[].id` | string | operativo | sí |
| salida 201 | `prueba.pasos[].curl` | string | configuracion | sí |
| salida 201 | `prueba.pasos[].extraer[]` | object | configuracion | no |
| salida 201 | `prueba.pasos[].criterio` | object | configuracion | no |
| salida 201 | `prueba.pasos[].continuar_si_falla` | string | configuracion | no |
| salida 201 | `prueba.pasos[].limpieza` | boolean | configuracion | no |
| salida 201 | `secretos_requeridos[]` | string | operativo | sí |
| salida 201 | `aviso` | string | operativo | no |

### `POST /api/objetos/{repositorio}/curls-plantilla`

Cargar en un nodo pruebas curl del catálogo de pruebas.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `plantilla` | string | configuracion | sí |
| entrada (cuerpo) | `host` | string | configuracion | sí |
| entrada (cuerpo) | `nombres[]` | string | configuracion | no |
| entrada (cuerpo) | `confirmar_hosts_nuevos[]` | string | configuracion | no |
| salida 200 | `creadas` | integer | operativo | sí |
| salida 200 | `salteadas` | integer | operativo | sí |
| salida 200 | `ids[]` | string | operativo | sí |
| salida 200 | `aviso` | string | operativo | no |

### `GET /api/objetos/{repositorio}/curls-sistema`

Variables que OMEGA completa sola en las pruebas curl de un nodo.

Acceso: Sesión con el permiso «ajustes» (roles: admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `sistema[].nombre` | string | configuracion | sí |
| salida 200 | `sistema[].origen` | string | configuracion | sí |
| salida 200 | `sistema[].valor` | string? | configuracion | sí |
| salida 200 | `sistema[].estado` | string | configuracion | sí |
| salida 200 | `repositorios[].id` | string | configuracion | sí |
| salida 200 | `repositorios[].nombre` | string | configuracion | sí |
| salida 200 | `repositorios[].url` | string | configuracion | sí |
| salida 200 | `repositorios[].ruta` | string | configuracion | sí |
| salida 200 | `repositorios[].rama` | string | configuracion | sí |
| salida 200 | `repositorios[].commit` | string | configuracion | sí |
| salida 200 | `repositorios[].lenguaje` | string | configuracion | sí |
| salida 200 | `repositorios[].lenguaje_sonar` | string | configuracion | sí |
| salida 200 | `repositorios[].evaluacion` | string | configuracion | sí |
| salida 200 | `repositorios[].fecha` | string | configuracion | sí |

### `GET /api/objetos/{repositorio}/curls/{prueba}`

Leer una prueba curl.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `id` | string | operativo | sí |
| salida 200 | `objeto` | string | operativo | sí |
| salida 200 | `revision` | integer | operativo | sí |
| salida 200 | `creada` | string | operativo | sí |
| salida 200 | `creada_por` | string | personal | sí |
| salida 200 | `prueba.version` | integer | configuracion | sí |
| salida 200 | `prueba.nombre` | string | configuracion | sí |
| salida 200 | `prueba.descripcion` | string | configuracion | no |
| salida 200 | `prueba.hosts_permitidos[]` | string | configuracion | sí |
| salida 200 | `prueba.permitir_tls_inseguro` | boolean | configuracion | no |
| salida 200 | `prueba.severidad` | string | operativo | no |
| salida 200 | `prueba.bloqueante` | boolean | operativo | no |
| salida 200 | `prueba.error_cuenta_incumplimiento` | boolean | operativo | no |
| salida 200 | `prueba.variables.*` | string | configuracion | no |
| salida 200 | `prueba.catalogo[]` | string | configuracion | no |
| salida 200 | `prueba.pasos[].id` | string | operativo | sí |
| salida 200 | `prueba.pasos[].curl` | string | configuracion | sí |
| salida 200 | `prueba.pasos[].extraer[]` | object | configuracion | no |
| salida 200 | `prueba.pasos[].criterio` | object | configuracion | no |
| salida 200 | `prueba.pasos[].continuar_si_falla` | string | configuracion | no |
| salida 200 | `prueba.pasos[].limpieza` | boolean | configuracion | no |
| salida 200 | `secretos_requeridos[]` | string | operativo | sí |

### `POST /api/objetos/{repositorio}/curls/{prueba}`

Reemplazar una prueba curl (revisión nueva).

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `prueba.version` | integer | configuracion | sí |
| entrada (cuerpo) | `prueba.nombre` | string | configuracion | sí |
| entrada (cuerpo) | `prueba.descripcion` | string | configuracion | no |
| entrada (cuerpo) | `prueba.hosts_permitidos[]` | string | configuracion | sí |
| entrada (cuerpo) | `prueba.permitir_tls_inseguro` | boolean | configuracion | no |
| entrada (cuerpo) | `prueba.severidad` | string | operativo | no |
| entrada (cuerpo) | `prueba.bloqueante` | boolean | operativo | no |
| entrada (cuerpo) | `prueba.error_cuenta_incumplimiento` | boolean | operativo | no |
| entrada (cuerpo) | `prueba.variables.*` | string | configuracion | no |
| entrada (cuerpo) | `prueba.catalogo[]` | string | configuracion | no |
| entrada (cuerpo) | `prueba.pasos[].id` | string | operativo | sí |
| entrada (cuerpo) | `prueba.pasos[].curl` | string | credencial | sí |
| entrada (cuerpo) | `prueba.pasos[].extraer[]` | object | configuracion | no |
| entrada (cuerpo) | `prueba.pasos[].criterio` | object | configuracion | no |
| entrada (cuerpo) | `prueba.pasos[].continuar_si_falla` | string | configuracion | no |
| entrada (cuerpo) | `prueba.pasos[].limpieza` | boolean | configuracion | no |
| salida 200 | `id` | string | operativo | sí |
| salida 200 | `objeto` | string | operativo | sí |
| salida 200 | `revision` | integer | operativo | sí |
| salida 200 | `creada` | string | operativo | sí |
| salida 200 | `creada_por` | string | personal | sí |
| salida 200 | `prueba.version` | integer | configuracion | sí |
| salida 200 | `prueba.nombre` | string | configuracion | sí |
| salida 200 | `prueba.descripcion` | string | configuracion | no |
| salida 200 | `prueba.hosts_permitidos[]` | string | configuracion | sí |
| salida 200 | `prueba.permitir_tls_inseguro` | boolean | configuracion | no |
| salida 200 | `prueba.severidad` | string | operativo | no |
| salida 200 | `prueba.bloqueante` | boolean | operativo | no |
| salida 200 | `prueba.error_cuenta_incumplimiento` | boolean | operativo | no |
| salida 200 | `prueba.variables.*` | string | configuracion | no |
| salida 200 | `prueba.catalogo[]` | string | configuracion | no |
| salida 200 | `prueba.pasos[].id` | string | operativo | sí |
| salida 200 | `prueba.pasos[].curl` | string | configuracion | sí |
| salida 200 | `prueba.pasos[].extraer[]` | object | configuracion | no |
| salida 200 | `prueba.pasos[].criterio` | object | configuracion | no |
| salida 200 | `prueba.pasos[].continuar_si_falla` | string | configuracion | no |
| salida 200 | `prueba.pasos[].limpieza` | boolean | configuracion | no |
| salida 200 | `secretos_requeridos[]` | string | operativo | sí |

### `POST /api/objetos/{repositorio}/curls/{prueba}/borrar`

Borrar una prueba curl.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `ok` | boolean | operativo | sí |

### `POST /api/objetos/{repositorio}/curls/{prueba}/ejecutar`

Ejecutar en seco una prueba curl.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `variables.*` | string | configuracion | no |
| entrada (cuerpo) | `repositorio` | string | operativo | sí |
| salida 200 | `estado` | string | operativo | sí |
| salida 200 | `pasos[].id` | string | operativo | sí |
| salida 200 | `pasos[].estado` | string | operativo | sí |
| salida 200 | `pasos[].motivo` | string | hallazgo | sí |
| salida 200 | `pasos[].error_tipo` | string | operativo | sí |
| salida 200 | `pasos[].error_contado` | boolean | operativo | sí |
| salida 200 | `pasos[].http_estado` | integer? | operativo | sí |
| salida 200 | `pasos[].duracion_ms` | integer | operativo | sí |
| salida 200 | `pasos[].aserciones` | object? | hallazgo | sí |
| salida 200 | `pasos[].extraidas[]` | string | operativo | sí |
| salida 200 | `pasos[].advertencias[]` | string | operativo | sí |
| salida 200 | `pasos[].evidencia` | object? | hallazgo | sí |
| salida 200 | `advertencias[]` | string | operativo | sí |
| salida 200 | `resultado` | integer | operativo | sí |
| salida 200 | `captura_hash` | string | operativo | sí |

### `GET /api/oidc/callback`

Regreso desde Entra ID.

Acceso: Pública.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (consulta) | `state` | string | credencial | no |
| entrada (consulta) | `code` | string | credencial | no |
| entrada (consulta) | `error` | string | operativo | no |

### `GET /api/oidc/login`

Iniciar el ingreso con Entra ID (redirección).

Acceso: Pública.

Sin campos de entrada ni de salida declarados.

### `GET /api/oidc/status`

Estado del ingreso con Entra ID.

Acceso: Pública.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `enabled` | boolean | publico | sí |
| salida 200 | `proveedor` | string | publico | sí |

### `POST /api/opa/simular`

Simular el gate anti-SSRF de OPA sobre un pedido curl, sin enviarlo.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `url` | string | configuracion | sí |
| entrada (cuerpo) | `headers[].name` | string | configuracion | sí |
| entrada (cuerpo) | `headers[].value` | string | credencial | no |
| entrada (cuerpo) | `timeout_s` | number | configuracion | no |
| salida 200 | `input.kind` | string | operativo | sí |
| salida 200 | `input.url` | string | configuracion | sí |
| salida 200 | `input.host` | string | configuracion | sí |
| salida 200 | `input.resolved_ips[]` | string | configuracion | sí |
| salida 200 | `input.allowlist[]` | string | configuracion | sí |
| salida 200 | `input.internal_hosts[]` | string | configuracion | sí |
| salida 200 | `input.timeout_s` | number | configuracion | sí |
| salida 200 | `input.headers[].name` | string | configuracion | sí |
| salida 200 | `input.headers[].redacted` | boolean | operativo | sí |
| salida 200 | `exit_code` | integer | operativo | sí |
| salida 200 | `deny[]` | string | operativo | sí |

### `GET /api/openapi.json`

Esta especificación OpenAPI.

Acceso: Sesión con el permiso «ajustes» (roles: admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `openapi` | string | operativo | sí |
| salida 200 | `info` | object | operativo | sí |
| salida 200 | `servers[]` | object | operativo | sí |
| salida 200 | `tags[]` | object | operativo | sí |
| salida 200 | `paths` | object | operativo | sí |
| salida 200 | `components` | object | operativo | sí |

### `GET /api/reports`

Versiones de informe.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (consulta) | `evaluation` | string | operativo | no |
| entrada (consulta) | `state` | string | operativo | no |
| salida 200 | `reports[].id` | string | operativo | sí |
| salida 200 | `reports[].evaluation_id` | string | operativo | sí |
| salida 200 | `reports[].kind` | string | operativo | sí |
| salida 200 | `reports[].title` | string | operativo | sí |
| salida 200 | `reports[].version` | integer | operativo | sí |
| salida 200 | `reports[].state` | string | operativo | sí |
| salida 200 | `reports[].partial` | boolean | operativo | sí |
| salida 200 | `reports[].sha256` | string | operativo | sí |
| salida 200 | `reports[].created_by` | string | personal | sí |
| salida 200 | `reports[].created` | string | operativo | sí |
| salida 200 | `reports[].submitted_by` | string? | personal | sí |
| salida 200 | `reports[].submitted` | string? | operativo | sí |
| salida 200 | `reports[].reviewed_by` | string? | personal | sí |
| salida 200 | `reports[].reviewed` | string? | operativo | sí |
| salida 200 | `reports[].justification` | string | operativo | sí |
| salida 200 | `reports[].published_by` | string? | personal | sí |
| salida 200 | `reports[].published` | string? | operativo | sí |

### `GET /api/reports/{version}`

Versión de informe con su contenido congelado.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `id` | string | operativo | sí |
| salida 200 | `evaluation_id` | string | operativo | sí |
| salida 200 | `kind` | string | operativo | sí |
| salida 200 | `title` | string | operativo | sí |
| salida 200 | `version` | integer | operativo | sí |
| salida 200 | `state` | string | operativo | sí |
| salida 200 | `partial` | boolean | operativo | sí |
| salida 200 | `sha256` | string | operativo | sí |
| salida 200 | `created_by` | string | personal | sí |
| salida 200 | `created` | string | operativo | sí |
| salida 200 | `submitted_by` | string? | personal | sí |
| salida 200 | `submitted` | string? | operativo | sí |
| salida 200 | `reviewed_by` | string? | personal | sí |
| salida 200 | `reviewed` | string? | operativo | sí |
| salida 200 | `justification` | string | operativo | sí |
| salida 200 | `published_by` | string? | personal | sí |
| salida 200 | `published` | string? | operativo | sí |
| salida 200 | `content.id` | string | operativo | sí |
| salida 200 | `content.created` | string | operativo | sí |
| salida 200 | `content.state` | string | operativo | sí |
| salida 200 | `content.artefactos_completos` | boolean | operativo | sí |
| salida 200 | `content.curls_no_ejecutadas` | integer | operativo | sí |
| salida 200 | `content.dast_motor` | object? | hallazgo | sí |
| salida 200 | `content.status` | string | operativo | sí |
| salida 200 | `content.context` | object? | operativo | sí |
| salida 200 | `content.branch` | string | codigo-fuente | sí |
| salida 200 | `content.source_name` | string | codigo-fuente | sí |
| salida 200 | `content.engines[]` | string | operativo | sí |
| salida 200 | `content.not_evaluated[]` | string | operativo | sí |
| salida 200 | `content.artifacts[].motor` | string | operativo | sí |
| salida 200 | `content.artifacts[].sha256` | string | operativo | sí |
| salida 200 | `content.artifacts[].created` | string | operativo | sí |
| salida 200 | `content.coverage.*.motores[]` | string | operativo | sí |
| salida 200 | `content.coverage.*.estado` | string | operativo | sí |
| salida 200 | `content.findings[].id` | string | hallazgo | sí |
| salida 200 | `content.findings[].engine` | string | operativo | sí |
| salida 200 | `content.findings[].capability` | string | operativo | sí |
| salida 200 | `content.findings[].rule` | string | hallazgo | sí |
| salida 200 | `content.findings[].message` | string | hallazgo | sí |
| salida 200 | `content.findings[].severity` | string | hallazgo | sí |
| salida 200 | `content.findings[].priority` | string | hallazgo | sí |
| salida 200 | `content.findings[].path` | string | codigo-fuente | sí |
| salida 200 | `content.findings[].line` | integer? | codigo-fuente | sí |
| salida 200 | `content.findings[].framework` | string | operativo | no |
| salida 200 | `content.findings[].remediation` | string | hallazgo | no |
| salida 200 | `content.findings[].cve` | string | hallazgo | no |
| salida 200 | `content.findings[].package` | string | codigo-fuente | no |
| salida 200 | `content.findings[].installed` | string | codigo-fuente | no |
| salida 200 | `content.findings[].fixed` | string | codigo-fuente | no |
| salida 200 | `content.findings[].description` | string | hallazgo | no |
| salida 200 | `content.findings[].references[]` | string | hallazgo | no |
| salida 200 | `content.findings[].excepcion` | object? | hallazgo | no |
| salida 200 | `content.findings[].en_kev` | boolean | hallazgo | no |
| salida 200 | `content.findings[].kev_fecha` | string? | hallazgo | no |
| salida 200 | `content.findings[].ransomware` | boolean | hallazgo | no |
| salida 200 | `content.findings[].epss` | number? | hallazgo | no |
| salida 200 | `content.findings[].epss_percentil` | number? | hallazgo | no |
| salida 200 | `content.findings[].nuevo` | boolean | operativo | no |
| salida 200 | `content.findings[].regla_bloqueante` | boolean | operativo | no |
| salida 200 | `content.findings[].estado_regla` | string | operativo | no |
| salida 200 | `content.findings[].detectado` | string | operativo | no |
| salida 200 | `content.findings[].due_days` | integer? | hallazgo | no |
| salida 200 | `content.findings[].vence` | string? | operativo | no |
| salida 200 | `content.findings[].plazo_estado` | string? | operativo | no |
| salida 200 | `content.findings[].resuelto` | string? | operativo | no |
| salida 200 | `content.priority_counts.*` | integer | hallazgo | no |
| salida 200 | `content.risk_level` | string | hallazgo | sí |
| salida 200 | `content.risk_reason` | string | hallazgo | sí |
| salida 200 | `content.intelligence.enabled` | boolean | configuracion | sí |
| salida 200 | `content.intelligence.kev` | object? | configuracion | sí |
| salida 200 | `content.intelligence.epss` | object? | configuracion | sí |
| salida 200 | `content.intelligence.umbral_epss` | number | configuracion | no |
| salida 200 | `content.intelligence.fuentes.*` | string | configuracion | no |
| salida 200 | `content.previous_evaluation` | boolean | operativo | sí |
| salida 200 | `content.source_type` | string | operativo | sí |
| salida 200 | `content.secret_alias_used` | string? | configuracion | sí |
| salida 200 | `content.commit` | string? | codigo-fuente | sí |
| salida 200 | `content.source_sha256` | string? | codigo-fuente | sí |
| salida 200 | `content.tools[].motor` | string | operativo | sí |
| salida 200 | `content.tools[].label` | string | operativo | sí |
| salida 200 | `content.tools[].capabilities[]` | string | operativo | sí |
| salida 200 | `content.tools[].image` | string | configuracion | sí |
| salida 200 | `content.tools[].estado` | string | operativo | sí |
| salida 200 | `content.tools[].bases` | string | configuracion | sí |
| salida 200 | `content.new_findings` | integer | hallazgo | sí |
| salida 200 | `content.plazos.vencido` | integer | hallazgo | sí |
| salida 200 | `content.plazos.por_vencer` | integer | hallazgo | sí |
| salida 200 | `content.plazos.en_plazo` | integer | hallazgo | sí |
| salida 200 | `content.plazos.resuelto` | integer | hallazgo | sí |
| salida 200 | `content.plazos.exceptuado` | integer | hallazgo | sí |
| salida 200 | `content.metricas.resueltos` | integer | hallazgo | sí |
| salida 200 | `content.metricas.mediana_dias_resolucion` | number? | hallazgo | sí |
| salida 200 | `content.metricas.resolucion_por_prioridad.*.resueltos` | integer | hallazgo | sí |
| salida 200 | `content.metricas.resolucion_por_prioridad.*.mediana_dias` | number? | hallazgo | sí |
| salida 200 | `content.metricas.abiertos` | integer | hallazgo | sí |
| salida 200 | `content.metricas.abiertos_por_severidad.*` | integer | hallazgo | no |
| salida 200 | `content.metricas.plazos.*` | integer | hallazgo | no |
| salida 200 | `content.metricas.tendencia[].fecha` | string | operativo | sí |
| salida 200 | `content.metricas.tendencia[].abiertos` | integer | hallazgo | sí |
| salida 200 | `content.reglas_deshabilitadas.*` | integer | operativo | no |
| salida 200 | `content.findings_count` | integer | hallazgo | sí |
| salida 200 | `content.components_count` | integer | operativo | sí |
| salida 200 | `content.limitations[]` | string | operativo | sí |
| salida 200 | `content.report_type` | string | operativo | sí |
| salida 200 | `content.generated_at` | string | operativo | sí |
| salida 200 | `content.summary.evaluaciones` | integer | operativo | sí |
| salida 200 | `content.summary.hallazgos_observados` | integer | hallazgo | sí |
| salida 200 | `content.summary.componentes_inventariados` | integer | operativo | sí |
| salida 200 | `content.summary.motores_con_evidencia` | integer | operativo | sí |
| salida 200 | `content.summary.motores_no_evaluados[]` | string | operativo | sí |
| salida 200 | `content.summary.mensaje` | string | operativo | sí |
| salida 200 | `content.summary.veredicto` | string | hallazgo | sí |
| salida 200 | `content.summary.decision` | string | hallazgo | sí |
| salida 200 | `content.summary.riesgo` | string | hallazgo | sí |
| salida 200 | `content.summary.motivo_riesgo` | string | hallazgo | sí |
| salida 200 | `content.summary.severidades.*` | integer | hallazgo | no |
| salida 200 | `content.summary.temas[].tema` | string | hallazgo | sí |
| salida 200 | `content.summary.temas[].prioridad` | string | hallazgo | sí |
| salida 200 | `content.summary.temas[].hallazgos` | integer | hallazgo | sí |
| salida 200 | `content.summary.plazos.vencido` | integer | hallazgo | sí |
| salida 200 | `content.summary.plazos.por_vencer` | integer | hallazgo | sí |
| salida 200 | `content.summary.plazos.en_plazo` | integer | hallazgo | sí |
| salida 200 | `content.summary.plazos.resuelto` | integer | hallazgo | sí |
| salida 200 | `content.summary.plazos.exceptuado` | integer | hallazgo | sí |
| salida 200 | `content.summary.metricas.resueltos` | integer | hallazgo | sí |
| salida 200 | `content.summary.metricas.mediana_dias_resolucion` | number? | hallazgo | sí |
| salida 200 | `content.summary.metricas.resolucion_por_prioridad.*.resueltos` | integer | hallazgo | sí |
| salida 200 | `content.summary.metricas.resolucion_por_prioridad.*.mediana_dias` | number? | hallazgo | sí |
| salida 200 | `content.summary.metricas.abiertos` | integer | hallazgo | sí |
| salida 200 | `content.summary.metricas.abiertos_por_severidad.*` | integer | hallazgo | no |
| salida 200 | `content.summary.metricas.plazos.*` | integer | hallazgo | no |
| salida 200 | `content.summary.metricas.tendencia[].fecha` | string | operativo | sí |
| salida 200 | `content.summary.metricas.tendencia[].abiertos` | integer | hallazgo | sí |
| salida 200 | `content.fragmentos.*.lineas[][]` | cualquiera | codigo-fuente | sí |
| salida 200 | `content.fragmentos.*.marcada` | integer | codigo-fuente | sí |
| salida 200 | `content.fragmentos.*.archivo` | string | codigo-fuente | sí |
| salida 200 | `content.curls[].prueba_id` | string | operativo | sí |
| salida 200 | `content.curls[].paso` | string | operativo | sí |
| salida 200 | `content.curls[].revision` | integer | operativo | sí |
| salida 200 | `content.curls[].objeto` | string | operativo | sí |
| salida 200 | `content.curls[].nombre` | string | configuracion | sí |
| salida 200 | `content.curls[].veredicto` | string | operativo | sí |
| salida 200 | `content.curls[].motivo` | string | hallazgo | sí |
| salida 200 | `content.curls[].asercion` | string | hallazgo | sí |
| salida 200 | `content.curls[].esperado` | string | personal | sí |
| salida 200 | `content.curls[].obtenido` | string | personal | sí |
| salida 200 | `content.curls[].inicio` | string | operativo | sí |
| salida 200 | `content.curls[].duracion_ms` | integer | operativo | sí |
| salida 200 | `content.curls[].captura_hash` | string | operativo | sí |
| salida 200 | `content.curls[].severidad` | string | operativo | sí |
| salida 200 | `content.curls[].bloqueante` | boolean | operativo | sí |
| salida 200 | `content.curls[].error_cuenta` | boolean | operativo | sí |
| salida 200 | `content.curls[].pasos[].prueba_id` | string | operativo | sí |
| salida 200 | `content.curls[].pasos[].paso` | string | operativo | sí |
| salida 200 | `content.curls[].pasos[].revision` | integer | operativo | sí |
| salida 200 | `content.curls[].pasos[].objeto` | string | operativo | sí |
| salida 200 | `content.curls[].pasos[].nombre` | string | configuracion | sí |
| salida 200 | `content.curls[].pasos[].veredicto` | string | operativo | sí |
| salida 200 | `content.curls[].pasos[].motivo` | string | hallazgo | sí |
| salida 200 | `content.curls[].pasos[].asercion` | string | hallazgo | sí |
| salida 200 | `content.curls[].pasos[].esperado` | string | personal | sí |
| salida 200 | `content.curls[].pasos[].obtenido` | string | personal | sí |
| salida 200 | `content.curls[].pasos[].inicio` | string | operativo | sí |
| salida 200 | `content.curls[].pasos[].duracion_ms` | integer | operativo | sí |
| salida 200 | `content.curls[].pasos[].captura_hash` | string | operativo | sí |
| salida 200 | `content.curls[].pasos[].severidad` | string | operativo | sí |
| salida 200 | `content.curls[].pasos[].bloqueante` | boolean | operativo | sí |
| salida 200 | `content.curls[].pasos[].error_cuenta` | boolean | operativo | sí |
| salida 200 | `content.openapi_document` | object | codigo-fuente | no |
| salida 200 | `content.alcance_datos.operaciones` | integer | operativo | sí |
| salida 200 | `content.alcance_datos.con_datos` | integer | operativo | sí |
| salida 200 | `content.alcance_datos.con_diferencias` | integer | operativo | sí |
| salida 200 | `content.source_inventory.fields[]` | object | codigo-fuente | no |
| salida 200 | `content.source_inventory.parts[].id` | string | operativo | sí |
| salida 200 | `content.source_inventory.parts[].carpeta` | string | codigo-fuente | sí |
| salida 200 | `content.source_inventory.parts[].lenguaje` | string | operativo | sí |
| salida 200 | `content.source_inventory.parts[].tipo` | string | operativo | sí |
| salida 200 | `content.source_inventory.parts[].nombre` | string | codigo-fuente | sí |
| salida 200 | `content.source_inventory.parts[].produccion` | boolean | operativo | sí |
| salida 200 | `content.source_inventory.endpoints[]` | object | codigo-fuente | no |
| salida 200 | `content.source_inventory.skipped` | integer | operativo | no |
| salida 200 | `content.source_inventory.hygiene[][]` | string | codigo-fuente | no |
| salida 200 | `content.source_inventory.destinations[]` | object | codigo-fuente | no |
| salida 200 | `content.source_inventory.crypto_files[]` | object | codigo-fuente | no |
| salida 200 | `content.actions[].finding_id` | string | hallazgo | sí |
| salida 200 | `content.actions[].rule` | string | hallazgo | sí |
| salida 200 | `content.actions[].location` | string | codigo-fuente | sí |
| salida 200 | `content.actions[].line` | integer? | codigo-fuente | sí |
| salida 200 | `content.actions[].severity` | string | hallazgo | sí |
| salida 200 | `content.actions[].priority` | string | hallazgo | sí |
| salida 200 | `content.actions[].title` | string | hallazgo | sí |
| salida 200 | `content.actions[].group` | string | hallazgo | sí |
| salida 200 | `content.actions[].treatment` | string | hallazgo | sí |
| salida 200 | `content.actions[].due_days` | integer? | hallazgo | sí |
| salida 200 | `content.actions[].detected` | string? | operativo | no |
| salida 200 | `content.actions[].due` | string? | operativo | no |
| salida 200 | `content.actions[].due_state` | string? | operativo | no |
| salida 200 | `content.actions[].resolved` | string? | operativo | no |

### `POST /api/reports/{version}/{accion}`

Enviar a revisión (analista), aprobar o rechazar con cuatro ojos, o publicar (revisor).

Acceso: Sesión con el permiso «borrador» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `decision` | string | operativo | sí |
| entrada (cuerpo) | `justification` | string | operativo | no |
| salida 200 | `id` | string | operativo | sí |
| salida 200 | `evaluation_id` | string | operativo | sí |
| salida 200 | `kind` | string | operativo | sí |
| salida 200 | `title` | string | operativo | sí |
| salida 200 | `version` | integer | operativo | sí |
| salida 200 | `state` | string | operativo | sí |
| salida 200 | `partial` | boolean | operativo | sí |
| salida 200 | `sha256` | string | operativo | sí |
| salida 200 | `created_by` | string | personal | sí |
| salida 200 | `created` | string | operativo | sí |
| salida 200 | `submitted_by` | string? | personal | sí |
| salida 200 | `submitted` | string? | operativo | sí |
| salida 200 | `reviewed_by` | string? | personal | sí |
| salida 200 | `reviewed` | string? | operativo | sí |
| salida 200 | `justification` | string | operativo | sí |
| salida 200 | `published_by` | string? | personal | sí |
| salida 200 | `published` | string? | operativo | sí |
| salida 409 | `error` | string | operativo | sí |

### `GET /api/reports/{version}/{formato}`

Versión de informe en HTML o PDF con su registro editorial.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `(cuerpo)` | string | hallazgo | sí |

### `GET /api/session`

Usuario de la sesión actual.

Acceso: Pública.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `username` | string | personal | sí |
| salida 200 | `display` | string | personal | sí |
| salida 200 | `role` | string | operativo | sí |
| salida 200 | `source` | string | operativo | sí |
| salida 200 | `permissions[]` | string | operativo | sí |
| salida 200 | `must_change_password` | boolean | operativo | sí |
| salida 200 | `mfa` | boolean | operativo | sí |

### `POST /api/session`

Iniciar sesión con usuario y contraseña locales.

Acceso: Pública. Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `username` | string | personal | sí |
| entrada (cuerpo) | `password` | string | credencial | sí |
| entrada (cuerpo) | `code` | string | credencial | no |
| salida 200 | `username` | string | personal | sí |
| salida 200 | `display` | string | personal | sí |
| salida 200 | `role` | string | operativo | sí |
| salida 200 | `source` | string | operativo | sí |
| salida 200 | `permissions[]` | string | operativo | sí |
| salida 200 | `must_change_password` | boolean | operativo | sí |
| salida 200 | `mfa` | boolean | operativo | sí |
| salida 401 | `error` | string | operativo | sí |
| salida 401 | `mfa_required` | boolean | operativo | no |

### `POST /api/session/logout`

Cerrar la sesión.

Acceso: Pública. Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `closed` | boolean | operativo | sí |

### `POST /api/session/mfa/disable`

Desactivar la verificación en dos pasos propia.

Acceso: Pública. Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `password` | string | credencial | sí |
| entrada (cuerpo) | `code` | string | credencial | sí |
| salida 200 | `enabled` | boolean | operativo | sí |

### `POST /api/session/mfa/enable`

Confirmar el código TOTP y recibir los códigos de recuperación.

Acceso: Pública. Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `code` | string | credencial | sí |
| salida 200 | `enabled` | boolean | operativo | sí |
| salida 200 | `recovery_codes[]` | string | credencial | sí |

### `POST /api/session/mfa/setup`

Iniciar el alta de la verificación en dos pasos (TOTP) propia.

Acceso: Pública. Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `secret` | string | credencial | sí |
| salida 200 | `otpauth` | string | credencial | sí |

### `POST /api/session/password`

Cambiar la contraseña propia (obligatorio en el primer ingreso del admin inicial).

Acceso: Pública. Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `current_password` | string | credencial | sí |
| entrada (cuerpo) | `new_password` | string | credencial | sí |
| salida 200 | `username` | string | personal | sí |
| salida 200 | `display` | string | personal | sí |
| salida 200 | `role` | string | operativo | sí |
| salida 200 | `source` | string | operativo | sí |
| salida 200 | `permissions[]` | string | operativo | sí |
| salida 200 | `must_change_password` | boolean | operativo | sí |
| salida 200 | `mfa` | boolean | operativo | sí |

### `GET /api/settings/almacenamiento`

Uso del volumen de fuentes y retención vigente.

Acceso: Sesión con el permiso «ajustes» (roles: admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `lote_offline.fecha` | string | operativo | sí |
| salida 200 | `lote_offline.edad_minutos` | integer | operativo | sí |
| salida 200 | `dias_retencion` | integer | configuracion | sí |
| salida 200 | `archivos` | integer | operativo | sí |
| salida 200 | `bytes` | integer | operativo | sí |
| salida 200 | `vencidas_archivos` | integer | operativo | sí |
| salida 200 | `vencidas_bytes` | integer | operativo | sí |
| salida 200 | `en_uso` | integer | operativo | sí |

### `POST /api/settings/almacenamiento`

Cambiar los días de retención de las fuentes.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `dias` | integer | configuracion | sí |
| salida 200 | `dias_retencion` | integer | configuracion | sí |
| salida 200 | `archivos` | integer | operativo | sí |
| salida 200 | `bytes` | integer | operativo | sí |
| salida 200 | `vencidas_archivos` | integer | operativo | sí |
| salida 200 | `vencidas_bytes` | integer | operativo | sí |
| salida 200 | `en_uso` | integer | operativo | sí |

### `POST /api/settings/almacenamiento/limpiar`

Simular (sin ejecutar) o liberar las fuentes vencidas.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `ejecutar` | boolean | operativo | no |
| salida 200 | `ejecutado` | boolean | operativo | sí |
| salida 200 | `borrados` | integer | operativo | sí |
| salida 200 | `reporte.dias_retencion` | integer | configuracion | sí |
| salida 200 | `reporte.archivos` | integer | operativo | sí |
| salida 200 | `reporte.bytes` | integer | operativo | sí |
| salida 200 | `reporte.vencidas_archivos` | integer | operativo | sí |
| salida 200 | `reporte.vencidas_bytes` | integer | operativo | sí |
| salida 200 | `reporte.en_uso` | integer | operativo | sí |

### `GET /api/settings/avisos`

Canal de salida de los avisos críticos (sin la URL).

Acceso: Sesión con el permiso «ajustes» (roles: admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `webhook_configurado` | boolean | configuracion | sí |
| salida 200 | `webhook_host` | string | configuracion | sí |
| salida 200 | `en_boveda` | boolean | configuracion | sí |
| salida 200 | `updated` | string? | operativo | sí |
| salida 200 | `updated_by` | string? | personal | sí |

### `POST /api/settings/avisos`

Configurar o quitar el webhook de los avisos críticos.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `webhook` | string | credencial | sí |
| salida 200 | `webhook_configurado` | boolean | configuracion | sí |
| salida 200 | `webhook_host` | string | configuracion | sí |
| salida 200 | `en_boveda` | boolean | configuracion | sí |
| salida 200 | `updated` | string? | operativo | sí |
| salida 200 | `updated_by` | string? | personal | sí |
| salida 503 | `error` | string | operativo | sí |

### `GET /api/settings/bases`

Estado de las bases offline de Trivy, Grype y OSV.

Acceso: Sesión con el permiso «ajustes» (roles: admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `motores.trivy.ultimo.id` | string | operativo | sí |
| salida 200 | `motores.trivy.ultimo.motor` | string | operativo | sí |
| salida 200 | `motores.trivy.ultimo.estado` | string | operativo | sí |
| salida 200 | `motores.trivy.ultimo.usuario` | string | personal | sí |
| salida 200 | `motores.trivy.ultimo.pedido` | string | operativo | sí |
| salida 200 | `motores.trivy.ultimo.fin` | string? | operativo | sí |
| salida 200 | `motores.trivy.ultimo.nota` | string | operativo | sí |
| salida 200 | `motores.trivy.actualizada` | string? | operativo | sí |
| salida 200 | `motores.grype.ultimo.id` | string | operativo | sí |
| salida 200 | `motores.grype.ultimo.motor` | string | operativo | sí |
| salida 200 | `motores.grype.ultimo.estado` | string | operativo | sí |
| salida 200 | `motores.grype.ultimo.usuario` | string | personal | sí |
| salida 200 | `motores.grype.ultimo.pedido` | string | operativo | sí |
| salida 200 | `motores.grype.ultimo.fin` | string? | operativo | sí |
| salida 200 | `motores.grype.ultimo.nota` | string | operativo | sí |
| salida 200 | `motores.grype.actualizada` | string? | operativo | sí |
| salida 200 | `motores.osv.ultimo.id` | string | operativo | sí |
| salida 200 | `motores.osv.ultimo.motor` | string | operativo | sí |
| salida 200 | `motores.osv.ultimo.estado` | string | operativo | sí |
| salida 200 | `motores.osv.ultimo.usuario` | string | personal | sí |
| salida 200 | `motores.osv.ultimo.pedido` | string | operativo | sí |
| salida 200 | `motores.osv.ultimo.fin` | string? | operativo | sí |
| salida 200 | `motores.osv.ultimo.nota` | string | operativo | sí |
| salida 200 | `motores.osv.actualizada` | string? | operativo | sí |
| salida 200 | `en_curso` | boolean | operativo | sí |
| salida 200 | `fecha_lote` | string? | operativo | sí |
| salida 200 | `lote_offline.fecha` | string | operativo | sí |
| salida 200 | `lote_offline.edad_minutos` | integer | operativo | sí |
| salida 200 | `ejecutor` | string | configuracion | sí |

### `POST /api/settings/bases/actualizar`

Actualizar la base offline de Trivy, Grype u OSV.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `motor` | string | configuracion | sí |
| salida 202 | `id` | string | operativo | sí |
| salida 202 | `motor` | string | operativo | sí |
| salida 202 | `estado` | string | operativo | sí |
| salida 202 | `usuario` | string | personal | sí |
| salida 202 | `pedido` | string | operativo | sí |

### `GET /api/settings/defectdojo`

Configuración del envío a DefectDojo (sin el token).

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `url` | string | configuracion | sí |
| salida 200 | `product_type` | string | configuracion | sí |
| salida 200 | `mode` | string | configuracion | sí |
| salida 200 | `verify_tls` | integer | configuracion | sí |
| salida 200 | `updated` | string | operativo | no |
| salida 200 | `updated_by` | string | personal | no |
| salida 200 | `token_configurado` | boolean | configuracion | sí |
| salida 200 | `listo` | boolean | operativo | sí |

### `POST /api/settings/defectdojo`

Guardar la configuración de DefectDojo.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `mode` | string | configuracion | sí |
| entrada (cuerpo) | `url` | string | configuracion | no |
| entrada (cuerpo) | `product_type` | string | configuracion | no |
| entrada (cuerpo) | `verify_tls` | boolean | configuracion | no |
| salida 200 | `url` | string | configuracion | sí |
| salida 200 | `product_type` | string | configuracion | sí |
| salida 200 | `mode` | string | configuracion | sí |
| salida 200 | `verify_tls` | integer | configuracion | sí |
| salida 200 | `updated` | string | operativo | no |
| salida 200 | `updated_by` | string | personal | no |
| salida 200 | `token_configurado` | boolean | configuracion | sí |
| salida 200 | `listo` | boolean | operativo | sí |

### `POST /api/settings/defectdojo/token`

Cargar o quitar el token de DefectDojo (va a un Secret).

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `token` | string | credencial | no |
| entrada (cuerpo) | `quitar` | boolean | operativo | no |
| salida 200 | `guardado` | boolean | operativo | sí |
| salida 200 | `aviso` | string | operativo | sí |
| salida 503 | `error` | string | operativo | sí |

### `GET /api/settings/inteligencia`

Estado de las bases KEV y EPSS.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `enabled` | boolean | configuracion | sí |
| salida 200 | `kev.source` | string | operativo | sí |
| salida 200 | `kev.fetched` | string? | operativo | sí |
| salida 200 | `kev.ok` | integer | operativo | sí |
| salida 200 | `kev.detail` | string | operativo | sí |
| salida 200 | `kev.items` | integer | operativo | sí |
| salida 200 | `epss.source` | string | operativo | sí |
| salida 200 | `epss.fetched` | string? | operativo | sí |
| salida 200 | `epss.ok` | integer | operativo | sí |
| salida 200 | `epss.detail` | string | operativo | sí |
| salida 200 | `epss.items` | integer | operativo | sí |
| salida 200 | `umbral_epss` | number | configuracion | sí |
| salida 200 | `fuentes.kev` | string | configuracion | sí |
| salida 200 | `fuentes.epss` | string | configuracion | sí |

### `POST /api/settings/inteligencia`

Activar o desactivar la inteligencia de explotación.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `enabled` | boolean | configuracion | sí |
| salida 200 | `enabled` | boolean | configuracion | sí |
| salida 200 | `kev.source` | string | operativo | sí |
| salida 200 | `kev.fetched` | string? | operativo | sí |
| salida 200 | `kev.ok` | integer | operativo | sí |
| salida 200 | `kev.detail` | string | operativo | sí |
| salida 200 | `kev.items` | integer | operativo | sí |
| salida 200 | `epss.source` | string | operativo | sí |
| salida 200 | `epss.fetched` | string? | operativo | sí |
| salida 200 | `epss.ok` | integer | operativo | sí |
| salida 200 | `epss.detail` | string | operativo | sí |
| salida 200 | `epss.items` | integer | operativo | sí |
| salida 200 | `umbral_epss` | number | configuracion | sí |
| salida 200 | `fuentes.kev` | string | configuracion | sí |
| salida 200 | `fuentes.epss` | string | configuracion | sí |

### `POST /api/settings/inteligencia/refresh`

Actualizar ahora las bases KEV y EPSS.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `enabled` | boolean | configuracion | sí |
| salida 200 | `kev.source` | string | operativo | sí |
| salida 200 | `kev.fetched` | string? | operativo | sí |
| salida 200 | `kev.ok` | integer | operativo | sí |
| salida 200 | `kev.detail` | string | operativo | sí |
| salida 200 | `kev.items` | integer | operativo | sí |
| salida 200 | `epss.source` | string | operativo | sí |
| salida 200 | `epss.fetched` | string? | operativo | sí |
| salida 200 | `epss.ok` | integer | operativo | sí |
| salida 200 | `epss.detail` | string | operativo | sí |
| salida 200 | `epss.items` | integer | operativo | sí |
| salida 200 | `umbral_epss` | number | configuracion | sí |
| salida 200 | `fuentes.kev` | string | configuracion | sí |
| salida 200 | `fuentes.epss` | string | configuracion | sí |

### `GET /api/settings/sso`

Configuración de SSO.

Acceso: Sesión con el permiso «ajustes» (roles: admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `tenant` | string | configuracion | sí |
| salida 200 | `client_id` | string | configuracion | sí |
| salida 200 | `redirect_base` | string | configuracion | sí |
| salida 200 | `roles.*` | string | configuracion | no |
| salida 200 | `enabled` | integer | configuracion | sí |
| salida 200 | `updated` | string | operativo | no |
| salida 200 | `updated_by` | string | personal | no |
| salida 200 | `secret_configurado` | boolean | configuracion | sí |
| salida 200 | `listo` | boolean | operativo | sí |
| salida 200 | `redirect_uri` | string | configuracion | sí |

### `POST /api/settings/sso`

Guardar la configuración de SSO.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `enabled` | boolean | configuracion | no |
| entrada (cuerpo) | `tenant` | string | configuracion | no |
| entrada (cuerpo) | `client_id` | string | configuracion | no |
| entrada (cuerpo) | `redirect_base` | string | configuracion | no |
| entrada (cuerpo) | `roles.*` | string | configuracion | no |
| salida 200 | `tenant` | string | configuracion | sí |
| salida 200 | `client_id` | string | configuracion | sí |
| salida 200 | `redirect_base` | string | configuracion | sí |
| salida 200 | `roles.*` | string | configuracion | no |
| salida 200 | `enabled` | integer | configuracion | sí |
| salida 200 | `updated` | string | operativo | no |
| salida 200 | `updated_by` | string | personal | no |
| salida 200 | `secret_configurado` | boolean | configuracion | sí |
| salida 200 | `listo` | boolean | operativo | sí |
| salida 200 | `redirect_uri` | string | configuracion | sí |

### `GET /api/users`

Usuarios y roles.

Acceso: Sesión con el permiso «usuarios» (roles: admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `users[].username` | string | personal | sí |
| salida 200 | `users[].display` | string | personal | sí |
| salida 200 | `users[].role` | string | operativo | sí |
| salida 200 | `users[].source` | string | operativo | sí |
| salida 200 | `users[].active` | boolean | operativo | sí |
| salida 200 | `users[].created` | string | operativo | sí |
| salida 200 | `users[].updated` | string | operativo | sí |
| salida 200 | `users[].locked` | boolean | operativo | sí |
| salida 200 | `users[].mfa` | boolean | operativo | sí |
| salida 200 | `roles[]` | string | operativo | sí |

### `POST /api/users`

Crear un usuario local.

Acceso: Sesión con el permiso «usuarios» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `username` | string | personal | sí |
| entrada (cuerpo) | `display` | string | personal | sí |
| entrada (cuerpo) | `role` | string | operativo | sí |
| entrada (cuerpo) | `password` | string | credencial | sí |
| salida 201 | `username` | string | personal | sí |
| salida 201 | `display` | string | personal | sí |
| salida 201 | `role` | string | operativo | sí |
| salida 201 | `source` | string | operativo | sí |
| salida 201 | `active` | boolean | operativo | sí |
| salida 201 | `created` | string | operativo | sí |
| salida 201 | `updated` | string | operativo | sí |
| salida 201 | `locked` | boolean | operativo | sí |
| salida 201 | `mfa` | boolean | operativo | sí |

### `POST /api/users/{usuario}`

Cambiar rol, estado o contraseña de un usuario, o desactivar su verificación en dos pasos.

Acceso: Sesión con el permiso «usuarios» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `role` | string | operativo | no |
| entrada (cuerpo) | `active` | boolean | operativo | no |
| entrada (cuerpo) | `password` | string | credencial | no |
| entrada (cuerpo) | `mfa` | boolean | operativo | no |
| salida 200 | `username` | string | personal | sí |
| salida 200 | `display` | string | personal | sí |
| salida 200 | `role` | string | operativo | sí |
| salida 200 | `source` | string | operativo | sí |
| salida 200 | `active` | boolean | operativo | sí |
| salida 200 | `created` | string | operativo | sí |
| salida 200 | `updated` | string | operativo | sí |
| salida 200 | `locked` | boolean | operativo | sí |
| salida 200 | `mfa` | boolean | operativo | sí |

### `GET /api/v3/backlog`

Backlog de cobertura (funciones sin herramienta).

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `items[].capability` | string | operativo | sí |
| salida 200 | `items[].technology` | string | operativo | sí |
| salida 200 | `items[].evaluation_id` | string | operativo | sí |
| salida 200 | `items[].created` | string | operativo | sí |
| salida 200 | `items[].repository` | string? | codigo-fuente | sí |
| salida 200 | `items[].branch` | string | codigo-fuente | sí |
| salida 200 | `items[].source_name` | string | codigo-fuente | sí |

### `GET /api/v3/controls`

Biblioteca de controles.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (consulta) | `product` | string | operativo | no |
| salida 200 | `controls[].technologies[]` | string | operativo | sí |
| salida 200 | `controls[].kind` | string | operativo | sí |
| salida 200 | `controls[].id` | string | operativo | sí |
| salida 200 | `controls[].label` | string | operativo | sí |
| salida 200 | `controls[].motor` | string | operativo | sí |
| salida 200 | `controls[].group` | string | operativo | sí |
| salida 200 | `controls[].applicability` | string | operativo | sí |
| salida 200 | `controls[].description` | string | operativo | sí |
| salida 200 | `controls[].default` | boolean | configuracion | sí |
| salida 200 | `controls[].command` | string | configuracion | sí |
| salida 200 | `controls[].base` | string | configuracion | sí |
| salida 200 | `controls[].hint` | string | operativo | sí |
| salida 200 | `recipes.*.checks[]` | string | operativo | sí |
| salida 200 | `recipes.*.variants.*` | string | configuracion | no |
| salida 200 | `recipes.*.frameworks.*` | string | operativo | no |
| salida 200 | `recipes.*.details.command` | string | configuracion | sí |
| salida 200 | `recipes.*.details.image` | string | configuracion | sí |
| salida 200 | `recipes.*.details.uid` | integer | configuracion | sí |
| salida 200 | `recipes.*.details.gid` | integer | configuracion | sí |
| salida 200 | `recipes.*.details.service_account` | string | configuracion | sí |
| salida 200 | `recipes.*.details.service_account_token` | boolean | configuracion | sí |
| salida 200 | `recipes.*.details.namespace` | string | configuracion | sí |
| salida 200 | `recipes.*.details.resources` | object | configuracion | sí |
| salida 200 | `recipes.*.details.job_deadline_seconds` | integer | configuracion | sí |
| salida 200 | `recipes.*.details.mounts[].path` | string | codigo-fuente | sí |
| salida 200 | `recipes.*.details.mounts[].read_only` | boolean | configuracion | sí |
| salida 200 | `recipes.*.output` | string | operativo | sí |
| salida 200 | `recipes.*.inner[]` | string | configuracion | sí |
| salida 200 | `pending_images[]` | string | operativo | sí |

### `POST /api/v3/controls`

Guardar los controles por defecto.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `defaults[]` | string | operativo | sí |
| entrada (cuerpo) | `product` | string? | operativo | no |
| salida 200 | `controls[].technologies[]` | string | operativo | sí |
| salida 200 | `controls[].kind` | string | operativo | sí |
| salida 200 | `controls[].id` | string | operativo | sí |
| salida 200 | `controls[].label` | string | operativo | sí |
| salida 200 | `controls[].motor` | string | operativo | sí |
| salida 200 | `controls[].group` | string | operativo | sí |
| salida 200 | `controls[].applicability` | string | operativo | sí |
| salida 200 | `controls[].description` | string | operativo | sí |
| salida 200 | `controls[].default` | boolean | configuracion | sí |
| salida 200 | `controls[].command` | string | configuracion | sí |
| salida 200 | `controls[].base` | string | configuracion | sí |
| salida 200 | `controls[].hint` | string | operativo | sí |

### `POST /api/v3/controls/{control}/command`

Guardar el comando editado de un control.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `command` | string | configuracion | sí |
| entrada (cuerpo) | `previous` | string | configuracion | sí |
| salida 200 | `command` | string | configuracion | sí |
| salida 200 | `base` | string | configuracion | sí |
| salida 200 | `hint` | string | operativo | sí |
| salida 409 | `error` | string | operativo | sí |

### `POST /api/v3/controls/{control}/test`

Probar el comando editado de un control.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `command` | string | configuracion | sí |
| salida 201 | `id` | string | operativo | sí |

### `POST /api/v3/dashboard`

Datos del tablero para una selección.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403. Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `scope` | string | operativo | no |
| entrada (cuerpo) | `from` | string | operativo | no |
| entrada (cuerpo) | `to` | string | operativo | no |
| entrada (cuerpo) | `production` | boolean | operativo | no |
| entrada (cuerpo) | `ids[]` | string | operativo | no |
| salida 200 | `repos` | integer | operativo | sí |
| salida 200 | `kev` | integer | hallazgo | sí |
| salida 200 | `incomplete` | integer | operativo | sí |
| salida 200 | `runs` | integer | operativo | sí |
| salida 200 | `with_evidence` | integer | operativo | sí |
| salida 200 | `counts.*` | integer | hallazgo | no |
| salida 200 | `latest.id` | string | operativo | sí |
| salida 200 | `latest.input_id` | string | operativo | sí |
| salida 200 | `latest.priority` | string | operativo | sí |
| salida 200 | `latest.state` | string | operativo | sí |
| salida 200 | `latest.note` | string | operativo | sí |
| salida 200 | `latest.created` | string | operativo | sí |
| salida 200 | `latest.updated` | string | operativo | sí |
| salida 200 | `latest.repository_id` | string? | operativo | sí |
| salida 200 | `latest.repository` | string? | codigo-fuente | sí |
| salida 200 | `latest.component` | string? | operativo | sí |
| salida 200 | `latest.product` | string? | operativo | sí |
| salida 200 | `latest.source_name` | string | codigo-fuente | sí |
| salida 200 | `latest.branch` | string | codigo-fuente | sí |
| salida 200 | `total` | integer | hallazgo | sí |
| salida 200 | `top[].id` | string | hallazgo | sí |
| salida 200 | `top[].engine` | string | operativo | sí |
| salida 200 | `top[].capability` | string | operativo | sí |
| salida 200 | `top[].rule` | string | hallazgo | sí |
| salida 200 | `top[].message` | string | hallazgo | sí |
| salida 200 | `top[].severity` | string | hallazgo | sí |
| salida 200 | `top[].priority` | string | hallazgo | sí |
| salida 200 | `top[].path` | string | codigo-fuente | sí |
| salida 200 | `top[].line` | integer? | codigo-fuente | sí |
| salida 200 | `top[].framework` | string | operativo | no |
| salida 200 | `top[].remediation` | string | hallazgo | no |
| salida 200 | `top[].cve` | string | hallazgo | no |
| salida 200 | `top[].package` | string | codigo-fuente | no |
| salida 200 | `top[].installed` | string | codigo-fuente | no |
| salida 200 | `top[].fixed` | string | codigo-fuente | no |
| salida 200 | `top[].description` | string | hallazgo | no |
| salida 200 | `top[].references[]` | string | hallazgo | no |
| salida 200 | `top[].excepcion` | object? | hallazgo | no |
| salida 200 | `top[].en_kev` | boolean | hallazgo | no |
| salida 200 | `top[].kev_fecha` | string? | hallazgo | no |
| salida 200 | `top[].ransomware` | boolean | hallazgo | no |
| salida 200 | `top[].epss` | number? | hallazgo | no |
| salida 200 | `top[].epss_percentil` | number? | hallazgo | no |
| salida 200 | `top[].nuevo` | boolean | operativo | no |
| salida 200 | `top[].regla_bloqueante` | boolean | operativo | no |
| salida 200 | `top[].estado_regla` | string | operativo | no |
| salida 200 | `top[].detectado` | string | operativo | no |
| salida 200 | `top[].due_days` | integer? | hallazgo | no |
| salida 200 | `top[].vence` | string? | operativo | no |
| salida 200 | `top[].plazo_estado` | string? | operativo | no |
| salida 200 | `top[].resuelto` | string? | operativo | no |
| salida 200 | `top[].run` | string | operativo | no |
| salida 200 | `top[].source` | string | codigo-fuente | no |
| salida 200 | `top[].product` | string? | operativo | no |
| salida 200 | `top[].branch` | string | codigo-fuente | no |
| salida 200 | `top[].date` | string? | operativo | no |
| salida 200 | `series[].date` | string | operativo | sí |
| salida 200 | `series[].counts.*` | integer | hallazgo | no |
| salida 200 | `series[].lanes` | integer | operativo | sí |
| salida 200 | `series[].abiertos` | integer | hallazgo | no |
| salida 200 | `recent[].id` | string | operativo | sí |
| salida 200 | `recent[].input_id` | string | operativo | sí |
| salida 200 | `recent[].priority` | string | operativo | sí |
| salida 200 | `recent[].state` | string | operativo | sí |
| salida 200 | `recent[].note` | string | operativo | sí |
| salida 200 | `recent[].created` | string | operativo | sí |
| salida 200 | `recent[].updated` | string | operativo | sí |
| salida 200 | `recent[].repository_id` | string? | operativo | sí |
| salida 200 | `recent[].repository` | string? | codigo-fuente | sí |
| salida 200 | `recent[].component` | string? | operativo | sí |
| salida 200 | `recent[].product` | string? | operativo | sí |
| salida 200 | `recent[].source_name` | string | codigo-fuente | sí |
| salida 200 | `recent[].branch` | string | codigo-fuente | sí |
| salida 200 | `remediacion.resueltos` | integer | hallazgo | sí |
| salida 200 | `remediacion.mediana_dias_resolucion` | number? | hallazgo | sí |
| salida 200 | `remediacion.resolucion_por_prioridad.*.resueltos` | integer | hallazgo | sí |
| salida 200 | `remediacion.resolucion_por_prioridad.*.mediana_dias` | number? | hallazgo | sí |
| salida 200 | `remediacion.abiertos` | integer | hallazgo | sí |
| salida 200 | `remediacion.abiertos_por_severidad.*` | integer | hallazgo | no |
| salida 200 | `remediacion.plazos.*` | integer | hallazgo | no |
| salida 200 | `remediacion.tendencia[].fecha` | string | operativo | sí |
| salida 200 | `remediacion.tendencia[].abiertos` | integer | hallazgo | sí |

### `GET /api/v3/evaluations`

Evaluaciones para las pantallas de v3.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `evaluations[].id` | string | operativo | sí |
| salida 200 | `evaluations[].input_id` | string | operativo | sí |
| salida 200 | `evaluations[].priority` | string | operativo | sí |
| salida 200 | `evaluations[].state` | string | operativo | sí |
| salida 200 | `evaluations[].note` | string | operativo | sí |
| salida 200 | `evaluations[].created` | string | operativo | sí |
| salida 200 | `evaluations[].updated` | string | operativo | sí |
| salida 200 | `evaluations[].repository_id` | string? | operativo | sí |
| salida 200 | `evaluations[].repository` | string? | codigo-fuente | sí |
| salida 200 | `evaluations[].component` | string? | operativo | sí |
| salida 200 | `evaluations[].product` | string? | operativo | sí |
| salida 200 | `evaluations[].source_name` | string | codigo-fuente | sí |
| salida 200 | `evaluations[].branch` | string | codigo-fuente | sí |
| salida 200 | `evaluations[].source_type` | string | operativo | sí |
| salida 200 | `evaluations[].secret_alias` | string? | configuracion | sí |

### `GET /api/v3/findings-search`

Buscar hallazgos.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (consulta) | `q` | string | hallazgo | no |
| entrada (consulta) | `run` | string | operativo | no |
| entrada (consulta) | `finding` | string | hallazgo | no |
| entrada (consulta) | `offset` | integer | operativo | no |
| entrada (consulta) | `current` | string | operativo | no |
| entrada (consulta) | `scope` | string | operativo | no |
| entrada (consulta) | `from` | string | operativo | no |
| entrada (consulta) | `to` | string | operativo | no |
| entrada (consulta) | `production` | string | operativo | no |
| entrada (consulta) | `ids` | array | operativo | no |
| entrada (consulta) | `severity` | string | hallazgo | no |
| entrada (consulta) | `priority` | string | hallazgo | no |
| entrada (consulta) | `product` | string | operativo | no |
| entrada (consulta) | `repo` | string | codigo-fuente | no |
| entrada (consulta) | `engine` | string | operativo | no |
| entrada (consulta) | `kev` | string | hallazgo | no |
| entrada (consulta) | `group` | string | operativo | no |
| salida 200 | `items[].id` | string | hallazgo | sí |
| salida 200 | `items[].engine` | string | operativo | sí |
| salida 200 | `items[].capability` | string | operativo | sí |
| salida 200 | `items[].rule` | string | hallazgo | sí |
| salida 200 | `items[].message` | string | hallazgo | sí |
| salida 200 | `items[].severity` | string | hallazgo | sí |
| salida 200 | `items[].priority` | string | hallazgo | sí |
| salida 200 | `items[].path` | string | codigo-fuente | sí |
| salida 200 | `items[].line` | integer? | codigo-fuente | sí |
| salida 200 | `items[].framework` | string | operativo | no |
| salida 200 | `items[].remediation` | string | hallazgo | no |
| salida 200 | `items[].cve` | string | hallazgo | no |
| salida 200 | `items[].package` | string | codigo-fuente | no |
| salida 200 | `items[].installed` | string | codigo-fuente | no |
| salida 200 | `items[].fixed` | string | codigo-fuente | no |
| salida 200 | `items[].description` | string | hallazgo | no |
| salida 200 | `items[].references[]` | string | hallazgo | no |
| salida 200 | `items[].excepcion` | object? | hallazgo | no |
| salida 200 | `items[].en_kev` | boolean | hallazgo | no |
| salida 200 | `items[].kev_fecha` | string? | hallazgo | no |
| salida 200 | `items[].ransomware` | boolean | hallazgo | no |
| salida 200 | `items[].epss` | number? | hallazgo | no |
| salida 200 | `items[].epss_percentil` | number? | hallazgo | no |
| salida 200 | `items[].nuevo` | boolean | operativo | no |
| salida 200 | `items[].regla_bloqueante` | boolean | operativo | no |
| salida 200 | `items[].estado_regla` | string | operativo | no |
| salida 200 | `items[].detectado` | string | operativo | no |
| salida 200 | `items[].due_days` | integer? | hallazgo | no |
| salida 200 | `items[].vence` | string? | operativo | no |
| salida 200 | `items[].plazo_estado` | string? | operativo | no |
| salida 200 | `items[].resuelto` | string? | operativo | no |
| salida 200 | `items[].control` | string | operativo | no |
| salida 200 | `items[].run` | string | operativo | no |
| salida 200 | `items[].product` | string? | operativo | no |
| salida 200 | `items[].branch` | string | codigo-fuente | no |
| salida 200 | `items[].repository` | string | codigo-fuente | no |
| salida 200 | `items[].repository_id` | string? | operativo | no |
| salida 200 | `items[].sources[]` | object | hallazgo | no |
| salida 200 | `total` | integer | operativo | sí |

### `GET /api/v3/git-providers`

Proveedores Git habilitados.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `providers[]` | string | configuracion | sí |
| salida 200 | `hosts.*` | string | configuracion | no |

### `POST /api/v3/git-providers`

Elegir los proveedores Git habilitados.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `providers[]` | string | configuracion | sí |
| salida 200 | `providers[]` | string | configuracion | sí |

### `POST /api/v3/inspect`

Preparar una fuente desde un ZIP o tar.gz.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 201 | `coverage_gaps[][]` | string | operativo | sí |
| salida 201 | `checks[].id` | string | operativo | sí |
| salida 201 | `checks[].label` | string | operativo | sí |
| salida 201 | `checks[].motor` | string | operativo | sí |
| salida 201 | `checks[].reason` | string | operativo | sí |
| salida 201 | `checks[].detectado[]` | string | codigo-fuente | sí |
| salida 201 | `profile.lenguajes[]` | string | operativo | sí |
| salida 201 | `profile.tecnologias[]` | string | operativo | sí |
| salida 201 | `profile.openapi[]` | string | codigo-fuente | sí |
| salida 201 | `profile.node_sin_lock[]` | string | codigo-fuente | sí |
| salida 201 | `profile.movil` | boolean | operativo | sí |
| salida 201 | `profile.archivos` | integer | operativo | sí |
| salida 201 | `profile.truncado` | boolean | operativo | sí |
| salida 201 | `profile.marcos_iac[]` | string | operativo | sí |
| salida 201 | `dependencies.*[]` | string | operativo | no |
| salida 201 | `scans[].motor` | string | operativo | sí |
| salida 201 | `scans[].label` | string | operativo | sí |
| salida 201 | `scans[].reason` | string | operativo | sí |
| salida 201 | `opciones.lenguajes[]` | string | operativo | sí |
| salida 201 | `opciones.tecnologias[]` | string | operativo | sí |
| salida 201 | `opciones.marcos_iac[]` | string | operativo | sí |
| salida 201 | `input_id` | string | operativo | no |
| salida 201 | `source_type` | string | operativo | no |

### `POST /api/v3/inspect-git`

Preparar una fuente desde un repositorio Git.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `provider` | string | configuracion | sí |
| entrada (cuerpo) | `project` | string | codigo-fuente | sí |
| entrada (cuerpo) | `branch` | string | codigo-fuente | no |
| entrada (cuerpo) | `secret_alias` | string | configuracion | no |
| entrada (cuerpo) | `history` | boolean | configuracion | no |
| salida 201 | `coverage_gaps[][]` | string | operativo | sí |
| salida 201 | `checks[].id` | string | operativo | sí |
| salida 201 | `checks[].label` | string | operativo | sí |
| salida 201 | `checks[].motor` | string | operativo | sí |
| salida 201 | `checks[].reason` | string | operativo | sí |
| salida 201 | `checks[].detectado[]` | string | codigo-fuente | sí |
| salida 201 | `profile.lenguajes[]` | string | operativo | sí |
| salida 201 | `profile.tecnologias[]` | string | operativo | sí |
| salida 201 | `profile.openapi[]` | string | codigo-fuente | sí |
| salida 201 | `profile.node_sin_lock[]` | string | codigo-fuente | sí |
| salida 201 | `profile.movil` | boolean | operativo | sí |
| salida 201 | `profile.archivos` | integer | operativo | sí |
| salida 201 | `profile.truncado` | boolean | operativo | sí |
| salida 201 | `profile.marcos_iac[]` | string | operativo | sí |
| salida 201 | `dependencies.*[]` | string | operativo | no |
| salida 201 | `scans[].motor` | string | operativo | sí |
| salida 201 | `scans[].label` | string | operativo | sí |
| salida 201 | `scans[].reason` | string | operativo | sí |
| salida 201 | `opciones.lenguajes[]` | string | operativo | sí |
| salida 201 | `opciones.tecnologias[]` | string | operativo | sí |
| salida 201 | `opciones.marcos_iac[]` | string | operativo | sí |
| salida 201 | `input_id` | string | operativo | no |
| salida 201 | `repository` | string | codigo-fuente | no |
| salida 201 | `commit` | string | codigo-fuente | no |
| salida 201 | `history` | boolean | configuracion | no |
| salida 201 | `source_type` | string | operativo | no |
| salida 201 | `secretAliasUsed` | string | configuracion | no |

### `POST /api/v3/launch`

Lanzar una evaluación desde el plan de análisis.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `input_id` | string | operativo | sí |
| entrada (cuerpo) | `selection.*` | boolean? | configuracion | no |
| entrada (cuerpo) | `profile_id` | string | operativo | no |
| entrada (cuerpo) | `repository_id` | string? | operativo | no |
| entrada (cuerpo) | `source_name` | string | codigo-fuente | no |
| entrada (cuerpo) | `branch` | string | codigo-fuente | no |
| entrada (cuerpo) | `priority` | string | operativo | no |
| entrada (cuerpo) | `defectdojo` | boolean | configuracion | no |
| salida 201 | `id` | string | operativo | sí |

### `GET /api/v3/overview`

Panel general.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (consulta) | `days` | string | operativo | no |
| entrada (consulta) | `scope` | string | operativo | no |
| salida 200 | `series[].date` | string | operativo | sí |
| salida 200 | `series[].counts.*` | integer | hallazgo | no |
| salida 200 | `series[].lanes` | integer | operativo | sí |
| salida 200 | `series[].abiertos` | integer | hallazgo | no |
| salida 200 | `components_total` | integer | operativo | sí |
| salida 200 | `repositories[].id` | string | operativo | sí |
| salida 200 | `repositories[].name` | string | codigo-fuente | sí |
| salida 200 | `repositories[].product` | string | operativo | sí |
| salida 200 | `repositories[].component` | string | operativo | sí |
| salida 200 | `repositories[].component_id` | string | operativo | sí |
| salida 200 | `repositories[].branch` | string | codigo-fuente | sí |
| salida 200 | `repositories[].evidence.*.date` | string | operativo | sí |
| salida 200 | `repositories[].evidence.*.run` | string | operativo | sí |
| salida 200 | `findings_count` | integer | hallazgo | sí |
| salida 200 | `critical` | integer | hallazgo | sí |
| salida 200 | `high` | integer | hallazgo | sí |
| salida 200 | `top[].id` | string | hallazgo | sí |
| salida 200 | `top[].engine` | string | operativo | sí |
| salida 200 | `top[].capability` | string | operativo | sí |
| salida 200 | `top[].rule` | string | hallazgo | sí |
| salida 200 | `top[].message` | string | hallazgo | sí |
| salida 200 | `top[].severity` | string | hallazgo | sí |
| salida 200 | `top[].priority` | string | hallazgo | sí |
| salida 200 | `top[].path` | string | codigo-fuente | sí |
| salida 200 | `top[].line` | integer? | codigo-fuente | sí |
| salida 200 | `top[].framework` | string | operativo | no |
| salida 200 | `top[].remediation` | string | hallazgo | no |
| salida 200 | `top[].cve` | string | hallazgo | no |
| salida 200 | `top[].package` | string | codigo-fuente | no |
| salida 200 | `top[].installed` | string | codigo-fuente | no |
| salida 200 | `top[].fixed` | string | codigo-fuente | no |
| salida 200 | `top[].description` | string | hallazgo | no |
| salida 200 | `top[].references[]` | string | hallazgo | no |
| salida 200 | `top[].excepcion` | object? | hallazgo | no |
| salida 200 | `top[].en_kev` | boolean | hallazgo | no |
| salida 200 | `top[].kev_fecha` | string? | hallazgo | no |
| salida 200 | `top[].ransomware` | boolean | hallazgo | no |
| salida 200 | `top[].epss` | number? | hallazgo | no |
| salida 200 | `top[].epss_percentil` | number? | hallazgo | no |
| salida 200 | `top[].nuevo` | boolean | operativo | no |
| salida 200 | `top[].regla_bloqueante` | boolean | operativo | no |
| salida 200 | `top[].estado_regla` | string | operativo | no |
| salida 200 | `top[].detectado` | string | operativo | no |
| salida 200 | `top[].due_days` | integer? | hallazgo | no |
| salida 200 | `top[].vence` | string? | operativo | no |
| salida 200 | `top[].plazo_estado` | string? | operativo | no |
| salida 200 | `top[].resuelto` | string? | operativo | no |
| salida 200 | `top[].repo` | string | codigo-fuente | no |
| salida 200 | `top[].run` | string | operativo | no |
| salida 200 | `top[].date` | string? | operativo | no |

### `GET /api/v3/pipeline`

Historial de evaluaciones del pipeline.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `evaluations[].id` | string | operativo | sí |
| salida 200 | `evaluations[].repository_id` | string? | operativo | sí |
| salida 200 | `evaluations[].repository` | string? | codigo-fuente | sí |
| salida 200 | `evaluations[].source_name` | string | codigo-fuente | sí |
| salida 200 | `evaluations[].branch` | string | codigo-fuente | sí |
| salida 200 | `evaluations[].created` | string | operativo | sí |
| salida 200 | `evaluations[].revision` | string? | codigo-fuente | sí |
| salida 200 | `evaluations[].profile` | string? | operativo | sí |

### `POST /api/v3/pipeline-token`

Emitir o revocar el token de CI de un repositorio.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `repository` | string | operativo | sí |
| entrada (cuerpo) | `action` | string | operativo | sí |
| salida 200 | `token` | string? | credencial | sí |

### `POST /api/v3/production-branch`

Fijar la rama productiva de un repositorio.

Acceso: Sesión con el permiso «catalogo» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `repo` | string | operativo | sí |
| entrada (cuerpo) | `branch` | string | codigo-fuente | sí |
| salida 200 | `saved` | boolean | operativo | sí |

### `POST /api/v3/profiles`

Guardar un perfil de escaneo.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `id` | string | operativo | no |
| entrada (cuerpo) | `name` | string | operativo | no |
| entrada (cuerpo) | `description` | string | operativo | no |
| entrada (cuerpo) | `selection.*` | boolean? | configuracion | no |
| entrada (cuerpo) | `delete` | boolean | operativo | no |
| salida 201 | `id` | string | operativo | sí |

### `POST /api/v3/repeat`

Repetir una evaluación.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `id` | string | operativo | sí |
| entrada (cuerpo) | `policy` | string | configuracion | sí |
| entrada (cuerpo) | `motor` | string | operativo | no |
| entrada (cuerpo) | `token` | string | credencial | no |
| salida 200 | `id` | string | operativo | sí |
| salida 201 | `id` | string | operativo | sí |

### `GET /api/v3/repositories/{repositorio}/{vista}`

Arquitectura o diagramas de un repositorio.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (consulta) | `evaluation` | string | operativo | no |
| salida 200 | `repositorio` | object | operativo | sí |
| salida 200 | `rama_productiva` | string? | codigo-fuente | sí |
| salida 200 | `evaluacion.id` | string | operativo | sí |
| salida 200 | `evaluacion.created` | string | operativo | sí |
| salida 200 | `evaluacion.branch` | string | codigo-fuente | sí |
| salida 200 | `evaluacion.state` | string | operativo | sí |
| salida 200 | `evaluacion.motores[]` | string | operativo | sí |
| salida 200 | `evaluaciones[].id` | string | operativo | sí |
| salida 200 | `evaluaciones[].created` | string | operativo | sí |
| salida 200 | `evaluaciones[].branch` | string | codigo-fuente | sí |
| salida 200 | `evaluaciones[].state` | string | operativo | sí |
| salida 200 | `evaluaciones[].motores[]` | string | operativo | sí |
| salida 200 | `arquitectura.repository_id` | string | operativo | sí |
| salida 200 | `arquitectura.revision` | integer | operativo | sí |
| salida 200 | `arquitectura.sha256` | string? | operativo | sí |
| salida 200 | `arquitectura.nodes[].id` | string | operativo | sí |
| salida 200 | `arquitectura.nodes[].estado` | string | operativo | sí |
| salida 200 | `arquitectura.nodes[].origin` | string | operativo | sí |
| salida 200 | `arquitectura.nodes[].zone` | string | operativo | sí |
| salida 200 | `arquitectura.nodes[].evidence[]` | string | hallazgo | sí |
| salida 200 | `arquitectura.nodes[].note` | string | operativo | sí |
| salida 200 | `arquitectura.nodes[].vigente` | boolean | operativo | sí |
| salida 200 | `arquitectura.nodes[].name` | string | codigo-fuente | sí |
| salida 200 | `arquitectura.nodes[].kind` | string | operativo | sí |
| salida 200 | `arquitectura.nodes[].x` | number | operativo | sí |
| salida 200 | `arquitectura.nodes[].y` | number | operativo | sí |
| salida 200 | `arquitectura.edges[].id` | string | operativo | sí |
| salida 200 | `arquitectura.edges[].estado` | string | operativo | sí |
| salida 200 | `arquitectura.edges[].origin` | string | operativo | sí |
| salida 200 | `arquitectura.edges[].zone` | string | operativo | sí |
| salida 200 | `arquitectura.edges[].evidence[]` | string | hallazgo | sí |
| salida 200 | `arquitectura.edges[].note` | string | operativo | sí |
| salida 200 | `arquitectura.edges[].vigente` | boolean | operativo | sí |
| salida 200 | `arquitectura.edges[].source` | string | operativo | sí |
| salida 200 | `arquitectura.edges[].target` | string | operativo | sí |
| salida 200 | `arquitectura.edges[].kind` | string | operativo | sí |
| salida 200 | `arquitectura.created` | string? | operativo | sí |
| salida 200 | `arquitectura.resumen.*` | integer | operativo | no |
| salida 200 | `cambios_detectados.revision` | integer | operativo | sí |
| salida 200 | `cambios_detectados.agregados` | integer | operativo | sí |
| salida 200 | `cambios_detectados.actualizados` | integer | operativo | sí |
| salida 200 | `cambios_detectados.no_redetectados` | integer | operativo | sí |
| salida 200 | `cambios_detectados.detectados` | integer | operativo | sí |
| salida 200 | `cambios_detectados.nombres.agregados[]` | string | codigo-fuente | sí |
| salida 200 | `cambios_detectados.nombres.actualizados[]` | string | codigo-fuente | sí |
| salida 200 | `cambios_detectados.nombres.no_redetectados[]` | string | codigo-fuente | sí |

### `POST /api/v3/revise-technologies`

Corregir las tecnologías detectadas.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `input_id` | string | operativo | sí |
| entrada (cuerpo) | `lenguajes[]` | string | operativo | no |
| entrada (cuerpo) | `tecnologias[]` | string | operativo | no |
| entrada (cuerpo) | `marcos_iac[]` | string | operativo | no |
| salida 200 | `coverage_gaps[][]` | string | operativo | sí |
| salida 200 | `checks[].id` | string | operativo | sí |
| salida 200 | `checks[].label` | string | operativo | sí |
| salida 200 | `checks[].motor` | string | operativo | sí |
| salida 200 | `checks[].reason` | string | operativo | sí |
| salida 200 | `checks[].detectado[]` | string | codigo-fuente | sí |
| salida 200 | `profile.lenguajes[]` | string | operativo | sí |
| salida 200 | `profile.tecnologias[]` | string | operativo | sí |
| salida 200 | `profile.openapi[]` | string | codigo-fuente | sí |
| salida 200 | `profile.node_sin_lock[]` | string | codigo-fuente | sí |
| salida 200 | `profile.movil` | boolean | operativo | sí |
| salida 200 | `profile.archivos` | integer | operativo | sí |
| salida 200 | `profile.truncado` | boolean | operativo | sí |
| salida 200 | `profile.marcos_iac[]` | string | operativo | sí |
| salida 200 | `dependencies.*[]` | string | operativo | no |
| salida 200 | `scans[].motor` | string | operativo | sí |
| salida 200 | `scans[].label` | string | operativo | sí |
| salida 200 | `scans[].reason` | string | operativo | sí |
| salida 200 | `opciones.lenguajes[]` | string | operativo | sí |
| salida 200 | `opciones.tecnologias[]` | string | operativo | sí |
| salida 200 | `opciones.marcos_iac[]` | string | operativo | sí |

### `POST /api/v3/schedule-delete`

Borrar una programación.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `id` | string | operativo | sí |
| entrada (cuerpo) | `version` | integer | operativo | sí |
| salida 200 | `ok` | boolean | operativo | sí |

### `POST /api/v3/schedule-pause`

Pausar una programación.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `id` | string | operativo | sí |
| entrada (cuerpo) | `version` | integer | operativo | sí |
| salida 200 | `paused` | boolean | operativo | sí |

### `POST /api/v3/schedule-resume`

Reanudar una programación.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `id` | string | operativo | sí |
| entrada (cuerpo) | `version` | integer | operativo | sí |
| salida 200 | `ok` | boolean | operativo | sí |

### `GET /api/v3/schedules`

Programaciones del usuario.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin).

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `items[].id` | string | operativo | sí |
| salida 200 | `items[].owner` | string | personal | sí |
| salida 200 | `items[].payload.input_id` | string | operativo | sí |
| salida 200 | `items[].payload.source_name` | string | codigo-fuente | sí |
| salida 200 | `items[].payload.branch` | string | codigo-fuente | sí |
| salida 200 | `items[].payload.repository_id` | string? | operativo | sí |
| salida 200 | `items[].payload.source_policy` | string | configuracion | sí |
| salida 200 | `items[].payload.control_policy` | string | configuracion | sí |
| salida 200 | `items[].payload.month_day` | integer | operativo | sí |
| salida 200 | `items[].payload.priority` | string | operativo | sí |
| salida 200 | `items[].payload.defectdojo` | boolean | configuracion | sí |
| salida 200 | `items[].payload.checks[]` | string | operativo | sí |
| salida 200 | `items[].payload.secret_alias` | string? | configuracion | no |
| salida 200 | `items[].payload.profile_id` | string | operativo | no |
| salida 200 | `items[].payload.selection.*` | boolean? | configuracion | no |
| salida 200 | `items[].payload.pinned_variants[]` | object | configuracion | no |
| salida 200 | `items[].payload.commands.*` | string | configuracion | no |
| salida 200 | `items[].payload.images.*` | string | configuracion | no |
| salida 200 | `items[].cadence` | string | operativo | sí |
| salida 200 | `items[].anchor` | string | operativo | sí |
| salida 200 | `items[].due` | string | operativo | sí |
| salida 200 | `items[].state` | string | operativo | sí |
| salida 200 | `items[].version` | integer | operativo | sí |
| salida 200 | `items[].last_run` | string? | operativo | sí |
| salida 200 | `items[].note` | string | operativo | sí |

### `POST /api/v3/schedules`

Crear o modificar una programación.

Acceso: Sesión con el permiso «evaluar» (roles: analista, revisor, admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `due` | string | operativo | sí |
| entrada (cuerpo) | `cadence` | string | operativo | sí |
| entrada (cuerpo) | `priority` | string | operativo | no |
| entrada (cuerpo) | `defectdojo` | boolean | configuracion | no |
| entrada (cuerpo) | `id` | string | operativo | no |
| entrada (cuerpo) | `version` | integer | operativo | no |
| entrada (cuerpo) | `scope` | string | operativo | no |
| entrada (cuerpo) | `input_id` | string | operativo | no |
| entrada (cuerpo) | `checks[]` | string | operativo | no |
| entrada (cuerpo) | `source_policy` | string | configuracion | no |
| entrada (cuerpo) | `control_policy` | string | configuracion | no |
| entrada (cuerpo) | `source_name` | string | codigo-fuente | no |
| entrada (cuerpo) | `branch` | string | codigo-fuente | no |
| entrada (cuerpo) | `repository_id` | string? | operativo | no |
| entrada (cuerpo) | `selection.*` | boolean? | configuracion | no |
| entrada (cuerpo) | `profile_id` | string | operativo | no |
| salida 200 | `id` | string | operativo | sí |

### `POST /api/v3/users/{usuario}/scope`

Asignar productos y colecciones a un lector.

Acceso: Sesión con el permiso «usuarios» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `nodes[]` | string | operativo | sí |
| salida 200 | `scope[]` | string | operativo | sí |

### `POST /api/v3/variant-preview`

Vista previa del comando de una variante.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403. Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `template` | string | operativo | sí |
| entrada (cuerpo) | `parameter` | string | configuracion | no |
| salida 200 | `command` | string | configuracion | sí |

### `GET /api/v3/variants`

Variantes y perfiles de escaneo.

Acceso: Sesión con el permiso «leer» (roles: lector, analista, revisor, admin, auditor). Un lector solo accede a las evaluaciones de los productos y colecciones que tiene asignados; los listados y vistas agregadas le responden 403.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `variants[].id` | string | operativo | sí |
| salida 200 | `variants[].template` | string | operativo | sí |
| salida 200 | `variants[].name` | string | operativo | sí |
| salida 200 | `variants[].motor` | string | operativo | sí |
| salida 200 | `variants[].parameter` | string | configuracion | sí |
| salida 200 | `variants[].included` | boolean | configuracion | sí |
| salida 200 | `variants[].blocking` | boolean | configuracion | sí |
| salida 200 | `variants[].active` | boolean | configuracion | sí |
| salida 200 | `variants[].predefined` | boolean | operativo | sí |
| salida 200 | `variants[].creator` | string? | personal | sí |
| salida 200 | `variants[].created` | string? | operativo | sí |
| salida 200 | `variants[].command` | string | configuracion | sí |
| salida 200 | `variants[].options[]` | cualquiera | configuracion | sí |
| salida 200 | `profiles[].id` | string | operativo | sí |
| salida 200 | `profiles[].name` | string | operativo | sí |
| salida 200 | `profiles[].description` | string | operativo | sí |
| salida 200 | `profiles[].selection.*` | boolean? | configuracion | no |

### `POST /api/v3/variants`

Guardar una variante de escaneo.

Acceso: Sesión con el permiso «ajustes» (roles: admin). Exige la cabecera CSRF.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| entrada (cuerpo) | `id` | string | operativo | no |
| entrada (cuerpo) | `template` | string | operativo | sí |
| entrada (cuerpo) | `name` | string | operativo | no |
| entrada (cuerpo) | `parameter` | string | configuracion | no |
| entrada (cuerpo) | `included` | boolean | configuracion | no |
| entrada (cuerpo) | `blocking` | boolean | configuracion | no |
| entrada (cuerpo) | `active` | boolean | configuracion | no |
| salida 201 | `id` | string | operativo | sí |

### `GET /api/version`

Versión de OMEGA y motores habilitados.

Acceso: Pública.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `product` | string | publico | sí |
| salida 200 | `major` | integer | publico | sí |
| salida 200 | `release` | string | publico | sí |
| salida 200 | `entorno` | string | publico | sí |
| salida 200 | `gitops.revision` | string | publico | sí |
| salida 200 | `gitops.sync` | string | publico | sí |
| salida 200 | `gitops.health` | string | publico | sí |
| salida 200 | `ui` | string | publico | sí |
| salida 200 | `engines[]` | string | publico | sí |
| salida 200 | `trivy_snapshot` | string? | publico | sí |

### `GET /internal/artifact/{evaluacion}/{motor}`

SBOM o SARIF de la evaluación, para los motores que dependen de ellos.

Acceso: Interna: solo los Jobs de OMEGA, con la credencial de la evaluación.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `(cuerpo)` | object | hallazgo | sí |
| salida 409 | `error` | string | operativo | sí |

### `POST /internal/curls/{evaluacion}`

Ejecutar las pruebas curl de la evaluación (pedido del Worker).

Acceso: Interna: solo los Jobs de OMEGA, con la credencial de la evaluación.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `pruebas` | integer | operativo | sí |
| salida 200 | `cumplen` | integer | operativo | sí |
| salida 200 | `no_cumplen` | integer | operativo | sí |
| salida 200 | `errores` | integer | operativo | sí |
| salida 409 | `error` | string | operativo | sí |

### `GET /internal/input/{evaluacion}`

Fuente a analizar (ZIP) para el Job de la evaluación.

Acceso: Interna: solo los Jobs de OMEGA, con la credencial de la evaluación.

Sin campos de entrada ni de salida declarados.

### `POST /internal/result/{evaluacion}/{motor}`

Resultado de un motor.

Acceso: Interna: solo los Jobs de OMEGA, con la credencial de la evaluación.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `sha256` | string | operativo | sí |

### `GET /salud`

Estado del Core.

Acceso: Pública.

| Dirección | Campo | Tipo | Clasificación | Obligatorio |
|---|---|---|---|---|
| salida 200 | `status` | string | publico | sí |
| salida 200 | `component` | string | publico | sí |
| salida 200 | `release` | string | publico | sí |
