# Inventario de datos de la base

Generado con `python3 -m omega.inventario_bd` desde el esquema real de la base SQLite: crea una base vacía con los inicializadores de cada módulo y lee `sqlite_master` y los `PRAGMA`, así que no puede quedar desfasado del código. No lee datos de ninguna base real. La clasificación y los metadatos de cada tabla salen de `omega/inventario_bd_registro.py` y usan el mismo vocabulario que el inventario de la API ([inventario-datos-api.md](inventario-datos-api.md)). No se edita a mano: `tests/test_inventario_bd.py` falla si se desvía.

53 tablas, 296 columnas, 1 vista y 5 triggers. Versión del esquema (`PRAGMA user_version`): 11. Para regenerar este inventario y el de la API: `python3 -m omega.inventario_bd` y `python3 -m omega.openapi inventario`.

## Resumen por clasificación

| Clasificación | Columnas | Tablas | Significado |
|---|---|---|---|
| credencial | 11 | 6 | Secreto que autentica o autoriza: contraseñas, tokens, códigos TOTP y de recuperación. |
| personal | 27 | 17 | Dato que identifica a una persona: usuario, nombre, correo, dirección de red. |
| codigo-fuente | 19 | 12 | Código, rutas de archivos o contenido de los repositorios analizados. |
| hallazgo | 21 | 6 | Resultado de un análisis de seguridad: vulnerabilidades, secretos detectados, evidencias. |
| operativo | 180 | 52 | Estado, identificadores, contadores y metadatos de funcionamiento de OMEGA. |
| configuracion | 38 | 21 | Ajustes de la instalación, de integraciones y de políticas. |
| publico | 0 | 0 | Información que el Core publica sin sesión. |

### Credenciales: dónde están

| Tabla | Columnas | Protección en reposo |
|---|---|---|
| `evaluations` | `token` | Texto plano en SQLite, sin cifrado de campo. El campo `token` se compara en claro (`hmac.compare_digest`), no como hash. |
| `oidc_pending` | `state`, `nonce`, `verifier` | Texto plano en SQLite, sin cifrado de campo. Son valores de un solo uso con vida de 10 minutos. |
| `sessions` | `token_hash` | El token no se guarda: solo su hash SHA-256 (`token_hash`). El resto, en claro. |
| `settings` | `value` | Texto plano en SQLite, sin cifrado de campo. La clave `avisos_webhook` guarda solo la referencia `boveda:omega-avisos-webhook`; la URL del webhook va cifrada con age en la bóveda. Sin bóveda (Docker local) queda la URL en claro. |
| `users` | `salt`, `pw_hash`, `totp_secret`, `recovery` | Contraseña: PBKDF2-HMAC-SHA256 con sal propia (`salt`, `pw_hash`, `iterations`). `totp_secret`: cifrado con age (`age-v1:`) si el Core tiene identidad age montada; en claro si no la tiene (modo local, el Core avisa al arrancar). `recovery`: lista de hashes SHA-256 de los códigos de recuperación. |
| `v3_pipeline_tokens` | `digest` | Solo se guarda el hash SHA-256 (`digest`); el token se muestra una sola vez. |

### Datos personales: dónde están

| Tabla | Columnas | Protección en reposo |
|---|---|---|
| `alcance_lector` | `username` | Texto plano en SQLite, sin cifrado de campo. |
| `audit_log` | `actor`, `detail` | Texto plano en SQLite, sin cifrado de campo. Triggers `audit_log_append_only_update` y `audit_log_append_only_delete`. |
| `avisos_criticos` | `visto_por` | Texto plano en SQLite, sin cifrado de campo. |
| `bases_actualizaciones` | `usuario` | Texto plano en SQLite, sin cifrado de campo. |
| `curl_pruebas` | `creada_por` | Texto plano en SQLite, sin cifrado de campo. Los valores `${SECRETO:alias}` no se guardan: se leen de la bóveda al ejecutar. |
| `dast_historial` | `actor` | Texto plano en SQLite, sin cifrado de campo. |
| `defectdojo_config` | `updated_by` | Texto plano en SQLite, sin cifrado de campo. |
| `defectdojo_sends` | `requested_by` | Texto plano en SQLite, sin cifrado de campo. |
| `excepciones_hallazgo` | `justificacion`, `solicitado_por`, `aprobado_por`, `revocado_por` | Texto plano en SQLite, sin cifrado de campo. |
| `oidc_config` | `updated_by` | Texto plano en SQLite, sin cifrado de campo. |
| `regla_estados` | `actualizado_por` | Texto plano en SQLite, sin cifrado de campo. |
| `report_versions` | `created_by`, `submitted_by`, `reviewed_by`, `justification`, `published_by` | Texto plano en SQLite, sin cifrado de campo. Triggers `report_content_immutable`, `report_closed_immutable` y `report_no_delete`; `sha256` ata el contenido. |
| `scan_variants` | `creator` | Texto plano en SQLite, sin cifrado de campo. |
| `schedules` | `owner` | Texto plano en SQLite, sin cifrado de campo. El `payload` lleva el alias del secreto de lectura, no su valor. |
| `sessions` | `username` | El token no se guarda: solo su hash SHA-256 (`token_hash`). El resto, en claro. |
| `settings` | `updated_by` | Texto plano en SQLite, sin cifrado de campo. La clave `avisos_webhook` guarda solo la referencia `boveda:omega-avisos-webhook`; la URL del webhook va cifrada con age en la bóveda. Sin bóveda (Docker local) queda la URL en claro. |
| `users` | `username`, `display`, `external_id` | Contraseña: PBKDF2-HMAC-SHA256 con sal propia (`salt`, `pw_hash`, `iterations`). `totp_secret`: cifrado con age (`age-v1:`) si el Core tiene identidad age montada; en claro si no la tiene (modo local, el Core avisa al arrancar). `recovery`: lista de hashes SHA-256 de los códigos de recuperación. |

## Respaldo

Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite. Todo lo que está en este inventario entra en el respaldo, que se escribe como `tar.gz` sin cifrar.

## Hallazgos del relevamiento

Datos sensibles en claro o sin plazo de conservación que surgieron al clasificar. Los que ya tienen un cambio lo dicen en el título.

### H1. URL del webhook de avisos (resuelto con límite)

- Tablas: settings
- Qué se vio: La URL HTTPS del webhook suele llevar un token. Con la bóveda disponible se guarda cifrada con age (alias reservado `omega-avisos-webhook`, uso `avisos`) y `settings.avisos_webhook` guarda solo `boveda:<alias>`; un valor en claro anterior se migra al arrancar el Core, con la bóveda comprobada antes de borrar el claro. Sin identidad age (Docker local) la URL sigue en claro y el Core lo avisa al arrancar. Mientras el webhook está en la bóveda no llega al respaldo de la base.
- Recomendación: Montar la identidad age en todo entorno que no sea de prueba. Si la identidad se pierde hay que volver a cargar el webhook: sin ella no se envían avisos (falla cerrada).

### H2. Credencial de evaluación en claro

- Tablas: evaluations
- Qué se vio: `evaluations.token` es la credencial con la que los Jobs leen la entrada y devuelven resultados. Se guarda y se compara en claro (`data.token`, `data.authenticated`), a diferencia de `sessions` y `v3_pipeline_tokens`, que guardan solo un hash. Mitigante: `authenticated` solo la acepta mientras la evaluación está en `running` o `cancelling`.
- Recomendación: Derivarla con HMAC a partir de una clave del servidor (bóveda) o guardar su hash. Hoy `data.token` la relee para armar los Jobs, así que cualquiera de las dos opciones exige cambiar ese flujo.

### H3. Secreto TOTP en claro sin identidad age

- Tablas: users
- Qué se vio: Sin identidad age montada (Docker local) `users.totp_secret` queda en base32 en claro. El Core lo avisa al arrancar; con identidad se cifra al primer ingreso (`omega/totp_secreto.py`).
- Recomendación: Montar la identidad age en todo entorno que no sea de prueba. Ya figura como P1 en `docs/seguridad/README.md`.

### H4. Respuestas de sistemas probados sin plazo de vencimiento propio

- Tablas: curl_resultados
- Qué se vio: `obtenido`, `esperado`, `motivo` y `captura_svg` guardan fragmentos de respuestas HTTP y una captura SVG de hasta 2 MB por prueba. Salen tapados por patrones, que pueden no cubrir todo dato personal o secreto. Solo se borran con la evaluación o al repetir la corrida.
- Recomendación: Definir un plazo de conservación para las capturas y registrar qué patrones de tapado se aplican.

### H5. Datos personales sin plazo de conservación

- Tablas: audit_log, users, report_versions
- Qué se vio: `audit_log` (usuario, dirección de red y texto libre) es de solo agregado y no vence; `users` no se borra, solo se desactiva; `report_versions` es inmutable y bloquea el borrado de su evaluación. No hay un plazo ni un procedimiento de supresión.
- Recomendación: Definir con el área legal el plazo de cada una y, si hace falta, un procedimiento de seudonimización que respete los triggers de inmutabilidad.

### H6. Filas que sobreviven al borrado de la evaluación

- Tablas: avisos_criticos, defectdojo_sends, scan_members, input_versions, input_sources, input_revisions
- Qué se vio: `data.delete_evaluation` no las limpia, y la purga de fuentes (`prune_inputs`) borra solo `inputs`. Contienen identificadores, nombres de repositorio y ramas, y el nombre del usuario que pidió el envío.
- Recomendación: Agregarlas a la lista de tablas que borra `delete_evaluation` y a `prune_inputs`, o documentar por qué se conservan.

### H7. Retención indefinida de tablas históricas

- Tablas: bases_actualizaciones, defectdojo_sends, curl_pruebas, excepciones_hallazgo
- Qué se vio: Nada las poda. Crecen sin límite y guardan nombres de usuario.
- Recomendación: Definir un plazo o una purga por antigüedad.

### H8. Estado de un login SSO abandonado

- Tablas: oidc_pending
- Qué se vio: `state`, `nonce` y el verificador PKCE están en claro. Los pendientes viejos se purgan solo cuando alguien inicia otro login.
- Recomendación: Purgarlos también en el hilo de retención. El riesgo es bajo: vencen a los 10 minutos y son de un solo uso.

### H9. El respaldo contiene todo en claro

- Tablas: todas
- Qué se vio: `omega/respaldo.py` escribe un `tar.gz` sin cifrar con toda la base: hashes de contraseñas, `evaluations.token`, la URL del webhook y, en modo local, secretos TOTP en claro.
- Recomendación: Tratar el respaldo como un secreto: cifrarlo (por ejemplo con age) y restringir quién lo lee y dónde se guarda.

## Relaciones entre tablas

La base no declara claves foráneas (`PRAGMA foreign_key_list` vacío en todas las tablas). Las relaciones que usa el código, y que hoy nada hace cumplir, son estas:

- `sessions.username` → `users.username`
- `alcance_lector.username` → `users.username`
- `alcance_lector.node_id` → `catalog_nodes.id`
- `alcance_lector.node_id` → `portfolio_groups.id`
- `evaluations.input_id` → `inputs.id`
- `evaluation_context.evaluation_id` → `evaluations.id`
- `evaluation_context.repository_id` → `catalog_nodes.id`
- `evaluation_contracts.evaluation_id` → `evaluations.id`
- `run_commands.evaluation_id` → `evaluations.id`
- `run_checks.evaluation_id` → `evaluations.id`
- `run_selection.evaluation_id` → `evaluations.id`
- `run_labels.evaluation_id` → `evaluations.id`
- `run_retries.parent_id` → `evaluations.id`
- `run_retries.child_id` → `evaluations.id`
- `coverage_backlog.evaluation_id` → `evaluations.id`
- `engine_tasks.evaluation_id` → `evaluations.id`
- `artifacts.evaluation_id` → `evaluations.id`
- `scan_members.eid` → `evaluations.id`
- `input_versions.input_id` → `inputs.id`
- `input_sources.input_id` → `inputs.id`
- `input_revisions.input_id` → `inputs.id`
- `validaciones_dinamicas.evaluation_id` → `evaluations.id`
- `dast_historial.evaluation_id` → `evaluations.id`
- `curl_resultados.evaluation_id` → `evaluations.id`
- `curl_resultados.prueba_id` → `curl_pruebas.id`
- `curl_pruebas.objeto` → `catalog_nodes.id`
- `report_versions.evaluation_id` → `evaluations.id`
- `catalog_nodes.parent_id` → `catalog_nodes.id`
- `portfolio_members.group_id` → `portfolio_groups.id`
- `portfolio_members.repo_id` → `catalog_nodes.id`
- `production_branches.repo_id` → `catalog_nodes.id`
- `architecture_revisions.repository_id` → `catalog_nodes.id`
- `excepciones_hallazgo.repository_id` → `catalog_nodes.id`
- `v3_pipeline_tokens.repository` → `catalog_nodes.id`
- `product_check_defaults.product` → `catalog_nodes.id`
- `defectdojo_sends.evaluation_id` → `evaluations.id`
- `defectdojo_scheduled.evaluation_id` → `evaluations.id`
- `defectdojo_scheduled.schedule_id` → `schedules.id`
- `avisos_criticos.evaluation_id` → `evaluations.id`
- `evaluacion_reglas_estado.evaluation_id` → `evaluations.id`

## Vistas

- `evaluation_display`: `id`, `input_id`, `priority`, `state`, `token`, `note`, `created`, `updated`, `repository_id`, `repository`, `component`, `product`, `branch`, `source_name`

## Detalle por tabla

### `alcance_lector`

Productos y colecciones que puede ver cada usuario con rol lector.

- Retención y borrado: Se reemplaza entero en cada asignación. No se borra al desactivar el usuario.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Escribe: `POST /api/v3/users/{usuario}/scope`
- Lectura: no determinado por ruta; filtra lo que ve el rol lector.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `username` | TEXT | no | PK1 | personal |  |
| `node_id` | TEXT | no | PK2 | operativo |  |

### `architecture_revisions`

Revisiones de la arquitectura declarada de cada repositorio.

- Retención y borrado: No se borra.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/architectures/{repositorio}`
- Escribe: `POST /api/architectures/{repositorio}`, `POST /api/architectures/{repositorio}/reconcile`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `repository_id` | TEXT | no | PK1 | operativo |  |
| `revision` | INTEGER | no | PK2 | operativo |  |
| `sha256` | TEXT | no |  | operativo |  |
| `snapshot` | TEXT | no |  | codigo-fuente | JSON de la arquitectura: componentes, flujos y diagramas. |
| `created` | TEXT | no |  | operativo |  |

### `artifacts`

Resultado de cada motor: huella y nombre del archivo en `results/`.

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo. El contenido del resultado vive en disco, no en la base.

Endpoints:

- Lee: `GET /api/evaluations/{evaluacion}/artifacts/{motor}`
- Escribe: `POST /internal/result/{evaluacion}/{motor}`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `motor` | TEXT | no | PK2 | operativo |  |
| `sha256` | TEXT | no |  | operativo |  |
| `filename` | TEXT | no |  | operativo |  |
| `created` | TEXT | no |  | operativo |  |

### `audit_log`

Registro de auditoría de las acciones sensibles (quién, qué, sobre qué).

- Retención y borrado: Solo agregado: dos triggers rechazan UPDATE y DELETE. No tiene vencimiento ni purga.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo. Triggers `audit_log_append_only_update` y `audit_log_append_only_delete`.
- Triggers: `audit_log_append_only_delete`, `audit_log_append_only_update`

Endpoints:

- Lee: `GET /api/audit`
- Escritura: no determinado por ruta; la hace `auth.audit()` desde muchas rutas.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | INTEGER | no | PK1 | operativo |  |
| `at` | TEXT | no |  | operativo |  |
| `actor` | TEXT | no |  | personal | Usuario; en un login fallido puede ser lo que escribió quien intentó entrar. |
| `action` | TEXT | no |  | operativo |  |
| `resource` | TEXT | no |  | operativo |  |
| `detail` | TEXT | no |  | personal | Texto libre; en eventos de sesión incluye `ip=<dirección>`. |

### `avisos_criticos`

Avisos de evaluaciones con hallazgos críticos y su entrega al webhook.

- Retención y borrado: No se borra, ni siquiera al borrar la evaluación.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/avisos`
- Escribe: `POST /api/avisos/{evaluacion}/visto`
- La creación del aviso: no determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `created` | TEXT | no |  | operativo |  |
| `criticos` | INTEGER | no |  | hallazgo |  |
| `nuevos` | INTEGER | no |  | hallazgo |  |
| `prioridades` | TEXT | no |  | hallazgo |  |
| `visto_por` | TEXT | sí |  | personal |  |
| `visto` | TEXT | sí |  | operativo |  |
| `canal` | TEXT | no |  | operativo |  |
| `intentos` | INTEGER | no |  | operativo |  |
| `canal_detalle` | TEXT | no |  | operativo | Estado del envío; no lleva la URL del webhook. |

### `bases_actualizaciones`

Pedidos de actualización de las bases de vulnerabilidades de los motores.

- Retención y borrado: No se borra.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/settings/bases`
- Escribe: `POST /api/settings/bases/actualizar`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | TEXT | no | PK1 | operativo |  |
| `motor` | TEXT | no |  | operativo |  |
| `estado` | TEXT | no |  | operativo |  |
| `usuario` | TEXT | no |  | personal |  |
| `pedido` | TEXT | no |  | operativo |  |
| `fin` | TEXT | sí |  | operativo |  |
| `lote` | TEXT | sí |  | operativo |  |
| `nota` | TEXT | no |  | operativo |  |

### `catalog_nodes`

Árbol del catálogo: institución, producto, componente y repositorio.

- Retención y borrado: No se borra.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.
- Índices: `ix_catalog_parent` (parent_id)

Endpoints:

- Lee: `GET /api/catalog`
- Escribe: `POST /api/catalog`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | TEXT | no | PK1 | operativo |  |
| `kind` | TEXT | no |  | operativo |  |
| `parent_id` | TEXT | sí |  | operativo |  |
| `name` | TEXT | no |  | codigo-fuente | Nombre de repositorios y productos. |
| `created` | TEXT | no |  | operativo |  |

### `control_commands`

Comandos configurados de cada control.

- Retención y borrado: Se sobrescribe. No se borra.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/v3/controls`
- Escribe: `POST /api/v3/controls/{control}/command`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `control` | TEXT | no | PK1 | operativo |  |
| `value` | TEXT | no |  | configuracion |  |

### `coverage_backlog`

Capacidades y tecnologías que la evaluación no pudo cubrir.

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/v3/backlog`
- Escritura: no determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `capability` | TEXT | no | PK2 | operativo |  |
| `technology` | TEXT | no | PK3 | codigo-fuente |  |

### `curl_pruebas`

Pruebas HTTP ad-hoc por objeto del catálogo, con todas sus revisiones. El curl se guarda ya con los secretos tapados.

- Retención y borrado: No se borra: el borrado es lógico (`borrada=1`) y las revisiones anteriores quedan.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo. Los valores `${SECRETO:alias}` no se guardan: se leen de la bóveda al ejecutar.
- Índices: `ix_curl_pruebas_objeto` (objeto)

Endpoints:

- Lee: `GET /api/curls`, `GET /api/objetos/{repositorio}/curls`, `GET /api/objetos/{repositorio}/curls/{prueba}`, `GET /api/objetos/{repositorio}/curls-sistema`
- Escribe: `POST /api/objetos/{repositorio}/curls`, `POST /api/objetos/{repositorio}/curls/{prueba}`, `POST /api/objetos/{repositorio}/curls/{prueba}/borrar`, `POST /api/objetos/{repositorio}/curls-plantilla`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | TEXT | no | PK1 | operativo |  |
| `revision` | INTEGER | no | PK2 | operativo |  |
| `objeto` | TEXT | no |  | operativo |  |
| `prueba` | TEXT | no |  | configuracion | JSON de la prueba: curl ya tapado, aserciones y variables declaradas. |
| `creada` | TEXT | no |  | operativo |  |
| `creada_por` | TEXT | no |  | personal |  |
| `borrada` | INTEGER | no |  | operativo |  |

### `curl_resultados`

Resultado de cada paso y de cada prueba curl en una evaluación, con la captura SVG.

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`). Una corrida nueva reemplaza la anterior de la misma evaluación.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo. El texto ya sale tapado de `variables.ejecutar_prueba`, pero el tapado se basa en patrones.

Endpoints:

- Lee: `GET /api/evaluations/{evaluacion}/curls`, `GET /api/evaluations/{evaluacion}/curls/{prueba}/captura.svg`
- Escribe: `POST /internal/curls/{evaluacion}`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `prueba_id` | TEXT | no | PK2 | operativo |  |
| `paso` | TEXT | no | PK3 | operativo |  |
| `revision` | INTEGER | no |  | operativo |  |
| `objeto` | TEXT | no |  | operativo |  |
| `nombre` | TEXT | no |  | operativo |  |
| `veredicto` | TEXT | no |  | hallazgo |  |
| `motivo` | TEXT | no |  | hallazgo | Puede citar la respuesta del sistema probado. |
| `asercion` | TEXT | no |  | hallazgo |  |
| `esperado` | TEXT | no |  | hallazgo |  |
| `obtenido` | TEXT | no |  | hallazgo | Fragmento de la respuesta del sistema probado, recortado y tapado. |
| `inicio` | TEXT | no |  | operativo |  |
| `duracion_ms` | INTEGER | no |  | operativo |  |
| `captura_hash` | TEXT | no |  | operativo | Nombre parecido a un secreto: Huella SHA-256 de integridad de la captura, no un secreto. |
| `captura_svg` | TEXT | no |  | hallazgo | Captura de la respuesta HTTP en SVG. |
| `severidad` | TEXT | no |  | hallazgo |  |
| `bloqueante` | INTEGER | no |  | operativo |  |
| `error_cuenta` | INTEGER | no |  | operativo |  |

### `dast_historial`

Historial de las validaciones dinámicas guardadas (huella y resumen).

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.
- Índices: `dast_historial_eval` (evaluation_id, id)

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | INTEGER | no | PK1 | operativo |  |
| `evaluation_id` | TEXT | no |  | operativo |  |
| `registrado_en` | TEXT | no |  | operativo |  |
| `origen` | TEXT | no |  | operativo |  |
| `actor` | TEXT | sí |  | personal |  |
| `sha256` | TEXT | no |  | operativo |  |
| `resumen` | TEXT | no |  | hallazgo | Resumen de los resultados. |

### `defectdojo_config`

Destino de la integración con DefectDojo. El token va en la bóveda, no acá.

- Retención y borrado: Una sola fila (`id=1`), se sobrescribe.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/settings/defectdojo`
- Escribe: `POST /api/settings/defectdojo`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | INTEGER | no | PK1 | operativo |  |
| `url` | TEXT | no |  | configuracion |  |
| `product_type` | TEXT | no |  | configuracion |  |
| `mode` | TEXT | no |  | configuracion |  |
| `verify_tls` | INTEGER | no |  | configuracion |  |
| `updated` | TEXT | no |  | operativo |  |
| `updated_by` | TEXT | no |  | personal |  |

### `defectdojo_scheduled`

Envíos a DefectDojo que dependen de una programación.

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `schedule_id` | TEXT | no |  | operativo |  |

### `defectdojo_sends`

Envíos de hallazgos a DefectDojo y su resultado.

- Retención y borrado: No se borra, ni siquiera al borrar la evaluación.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/evaluations/{evaluacion}/defectdojo`, `GET /api/evaluations/{evaluacion}/defectdojo/resumen`
- Escribe: `POST /api/evaluations/{evaluacion}/defectdojo`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | INTEGER | no | PK1 | operativo |  |
| `evaluation_id` | TEXT | no |  | operativo |  |
| `state` | TEXT | no |  | operativo |  |
| `findings` | INTEGER | no |  | operativo |  |
| `detail` | TEXT | no |  | operativo | Mensaje del resultado del envío. |
| `requested_by` | TEXT | no |  | personal |  |
| `created` | TEXT | no |  | operativo |  |
| `test_id` | INTEGER | sí |  | operativo |  |

### `engine_tasks`

Estado de cada tarea de motor (etapa, Job de Kubernetes, código de salida).

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- No determinado por ruta; las actualiza el Worker.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `motor` | TEXT | no | PK2 | operativo |  |
| `stage` | TEXT | no | PK3 | operativo |  |
| `state` | TEXT | no |  | operativo |  |
| `started` | TEXT | no |  | operativo |  |
| `finished` | TEXT | sí |  | operativo |  |
| `detail` | TEXT | no |  | operativo | Mensaje de estado; puede incluir rutas del código analizado. |
| `exit_code` | INTEGER | sí |  | operativo |  |
| `heartbeat` | TEXT | sí |  | operativo |  |
| `job` | TEXT | sí |  | operativo |  |
| `execution_details` | TEXT | sí |  | operativo | JSON con detalles de ejecución del Job. |

### `epss`

Puntaje EPSS de cada CVE consultado, copia de una fuente pública.

- Retención y borrado: Se reescribe al vencer el TTL; no se borra.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `cve` | TEXT | no | PK1 | operativo |  |
| `score` | REAL | no |  | operativo |  |
| `percentile` | REAL | no |  | operativo |  |
| `date` | TEXT | no |  | operativo |  |
| `fetched` | TEXT | no |  | operativo |  |

### `evaluacion_reglas_estado`

Foto de los estados de las reglas SAST vigentes al crear cada evaluación.

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `estados` | TEXT | no |  | configuracion | JSON con los estados de regla y categoría. |

### `evaluation_context`

Repositorio del catálogo al que pertenece cada evaluación.

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `repository_id` | TEXT | no |  | operativo |  |

### `evaluation_contracts`

Contrato de ejecución congelado de la evaluación y su inventario de componentes.

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/evaluations/{evaluacion}/runtime-contract`
- Escritura: no determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `document` | TEXT | no |  | configuracion | JSON del contrato: motores, imágenes y comandos. |
| `inventory` | TEXT | no |  | codigo-fuente | JSON del inventario de componentes (SBOM) del código analizado. |

### `evaluations`

Cada evaluación de seguridad: su estado, su prioridad y la credencial con la que los Jobs devuelven resultados.

- Retención y borrado: Se borra a pedido (`POST /api/evaluations/{evaluacion}/delete`), solo si terminó y no tiene versiones de informe archivadas.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo. El campo `token` se compara en claro (`hmac.compare_digest`), no como hash.

Endpoints:

- Lee: `GET /api/evaluations`, `GET /api/evaluations/{evaluacion}`, `GET /api/v3/evaluations`
- Escribe: `POST /api/evaluations`, `POST /api/evaluations/{evaluacion}/cancel`, `POST /api/evaluations/{evaluacion}/delete`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | TEXT | no | PK1 | operativo |  |
| `input_id` | TEXT | no |  | operativo |  |
| `priority` | TEXT | no |  | operativo |  |
| `state` | TEXT | no |  | operativo |  |
| `token` | TEXT | no |  | credencial | Credencial de la evaluación, en claro; la usan solo los Jobs de OMEGA. |
| `note` | TEXT | no |  | operativo |  |
| `created` | TEXT | no |  | operativo |  |
| `updated` | TEXT | no |  | operativo |  |

### `excepciones_hallazgo`

Excepciones de riesgo aprobadas por hallazgo y repositorio (solicitud, aprobación, vencimiento).

- Retención y borrado: No se borra: se revoca (`estado='revocada'`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.
- Índices: `excepciones_hallazgo_repo` (repository_id, finding_id, estado)

Endpoints:

- Ninguna ruta de la API la escribe ni la lee hoy: `omega/excepciones.py` solo la usa el análisis (`analisis.aplicar`).

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | TEXT | no | PK1 | operativo |  |
| `repository_id` | TEXT | no |  | operativo |  |
| `finding_id` | TEXT | no |  | hallazgo |  |
| `regla` | TEXT | sí |  | hallazgo |  |
| `ruta` | TEXT | sí |  | codigo-fuente |  |
| `justificacion` | TEXT | no |  | personal | Texto libre del solicitante; puede nombrar personas. |
| `solicitado_por` | TEXT | no |  | personal |  |
| `solicitado_en` | TEXT | no |  | operativo |  |
| `aprobado_por` | TEXT | sí |  | personal |  |
| `aprobado_en` | TEXT | sí |  | operativo |  |
| `vence` | TEXT | no |  | operativo |  |
| `estado` | TEXT | no |  | operativo |  |
| `revocado_por` | TEXT | sí |  | personal |  |
| `revocado_en` | TEXT | sí |  | operativo |  |

### `input_revisions`

Repositorio, revisión y referencia pedida de cada entrada clonada de Git.

- Retención y borrado: No se borra: la purga de fuentes borra `inputs` pero no esta tabla.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `input_id` | TEXT | no | PK1 | operativo |  |
| `repository` | TEXT | no |  | codigo-fuente |  |
| `revision` | TEXT | no |  | codigo-fuente |  |
| `requested_ref` | TEXT | no |  | codigo-fuente |  |

### `input_sources`

Cómo se obtuvo cada entrada (tipo de fuente y alias del secreto de lectura).

- Retención y borrado: No se borra: la purga de fuentes borra `inputs` pero no esta tabla.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo. El valor del secreto no está acá, solo su alias en la bóveda.

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `input_id` | TEXT | no | PK1 | operativo |  |
| `source_type` | TEXT | no |  | operativo |  |
| `secret_alias` | TEXT | sí |  | configuracion | Alias en la bóveda, no el secreto. Nombre parecido a un secreto: Nombre (alias) del secreto en la bóveda; el valor no está en la base. |

### `input_versions`

Versión que declara el propio código analizado (archivo VERSION).

- Retención y borrado: No se borra: la purga de fuentes borra `inputs` pero no esta tabla.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `input_id` | TEXT | no | PK1 | operativo |  |
| `version` | TEXT | no |  | codigo-fuente |  |
| `origen` | TEXT | no |  | codigo-fuente |  |

### `inputs`

Archivos ZIP cargados para analizar (el contenido va a disco, acá solo su registro).

- Retención y borrado: El ZIP y la fila vencen según `OMEGA_RETENCION_FUENTES_DIAS` o el ajuste «dias_fuentes» (1 a 365, por defecto 7); la purga corre cada hora (`data.prune_inputs`) y no toca lo que usa una evaluación activa.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo. El ZIP vive en `inputs/` con permisos 0600.

Endpoints:

- No determinado por ruta: la escriben las rutas de carga y lanzamiento.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | TEXT | no | PK1 | operativo |  |
| `sha256` | TEXT | no |  | operativo |  |
| `filename` | TEXT | no |  | codigo-fuente | Nombre del archivo subido. |
| `created` | TEXT | no |  | operativo |  |

### `intel_status`

Estado de la última actualización de cada fuente de inteligencia.

- Retención y borrado: Se sobrescribe por fuente.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/settings/inteligencia`
- Escribe: `POST /api/settings/inteligencia/refresh`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `source` | TEXT | no | PK1 | operativo |  |
| `fetched` | TEXT | sí |  | operativo |  |
| `ok` | INTEGER | no |  | operativo |  |
| `detail` | TEXT | no |  | operativo |  |
| `items` | INTEGER | no |  | operativo |  |

### `kev`

Catálogo KEV de CISA (vulnerabilidades explotadas), copia de una fuente pública.

- Retención y borrado: Se reemplaza entero en cada actualización.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/settings/inteligencia`
- Escribe: `POST /api/settings/inteligencia/refresh`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `cve` | TEXT | no | PK1 | operativo |  |
| `added` | TEXT | no |  | operativo |  |
| `name` | TEXT | no |  | operativo |  |
| `ransomware` | INTEGER | no |  | operativo |  |

### `oidc_config`

Configuración del inicio de sesión con Entra ID (SSO). El secreto del cliente va en un archivo montado, no acá.

- Retención y borrado: Una sola fila (`id=1`), se sobrescribe. No se borra.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/settings/sso`, `GET /api/oidc/status`
- Escribe: `POST /api/settings/sso`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | INTEGER | no | PK1 | operativo |  |
| `tenant` | TEXT | no |  | configuracion |  |
| `client_id` | TEXT | no |  | configuracion |  |
| `redirect_base` | TEXT | no |  | configuracion |  |
| `roles` | TEXT | no |  | configuracion |  |
| `enabled` | INTEGER | no |  | configuracion |  |
| `updated` | TEXT | no |  | operativo |  |
| `updated_by` | TEXT | no |  | personal |  |

### `oidc_pending`

Inicios de sesión SSO a medio hacer (`state`, `nonce`, verificador PKCE).

- Retención y borrado: Un solo uso: se borra la fila al volver de Entra ID. Las abandonadas se purgan a los 10 minutos, pero solo cuando alguien inicia otro login (`oidc.authorize_url`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo. Son valores de un solo uso con vida de 10 minutos.

Endpoints:

- Escribe: `GET /api/oidc/login`, `GET /api/oidc/callback`
- Lectura: no determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `state` | TEXT | no | PK1 | credencial | Anti-CSRF del flujo, un solo uso. |
| `nonce` | TEXT | no |  | credencial | Un solo uso. |
| `verifier` | TEXT | no |  | credencial | Verificador PKCE; con él se canjea el código. |
| `created` | REAL | no |  | operativo |  |

### `portfolio_groups`

Colecciones de repositorios.

- Retención y borrado: No se borra.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.
- Índices: `sqlite_autoindex_portfolio_groups_2` (único, name)

Endpoints:

- Escribe: `POST /api/catalog/collections`
- Lectura: no determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | TEXT | no | PK1 | operativo |  |
| `name` | TEXT | no |  | configuracion |  |

### `portfolio_members`

Repositorios de cada colección.

- Retención y borrado: No se borra.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Escribe: `POST /api/catalog/collections`
- Lectura: no determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `group_id` | TEXT | no | PK1 | operativo |  |
| `repo_id` | TEXT | no | PK2 | operativo |  |

### `product_check_defaults`

Controles marcados por defecto de cada producto.

- Retención y borrado: Se sobrescribe. No se borra.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/v3/controls`
- Escribe: `POST /api/v3/controls`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `product` | TEXT | no | PK1 | operativo |  |
| `value` | TEXT | no |  | configuracion |  |

### `production_branches`

Rama productiva declarada de cada repositorio.

- Retención y borrado: Se sobrescribe. No se borra.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Escribe: `POST /api/v3/production-branch`
- Lectura: no determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `repo_id` | TEXT | no | PK1 | operativo |  |
| `branch` | TEXT | no |  | codigo-fuente |  |

### `regla_estados`

Estado (bloqueante, informativa, deshabilitada) y severidad que un administrador fijó para una regla SAST o una categoría OWASP.

- Retención y borrado: Se sobrescribe por regla o categoría; quitar el estado borra la fila.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/controles/reglas`
- Escribe: `PATCH /api/controles/reglas`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `ambito` | TEXT | no | PK1 | operativo |  |
| `clave` | TEXT | no | PK2 | operativo | Id de la regla del catálogo o código OWASP. |
| `estado` | TEXT | no |  | configuracion |  |
| `severidad` | TEXT | sí |  | configuracion |  |
| `actualizado_por` | TEXT | no |  | personal | Usuario que hizo el último cambio. |
| `actualizado_en` | TEXT | no |  | operativo |  |

### `report_versions`

Versiones de informe archivadas con su flujo borrador, revisión y publicación.

- Retención y borrado: Inmutable: triggers impiden borrarla y cambiar el contenido. No tiene vencimiento, y bloquea el borrado de su evaluación.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo. Triggers `report_content_immutable`, `report_closed_immutable` y `report_no_delete`; `sha256` ata el contenido.
- Triggers: `report_closed_immutable`, `report_content_immutable`, `report_no_delete`
- Índices: `ix_report_eval` (evaluation_id, kind), `sqlite_autoindex_report_versions_2` (único, evaluation_id, kind, version)

Endpoints:

- Lee: `GET /api/reports`, `GET /api/reports/{version}`, `GET /api/reports/{version}/{formato}`, `GET /api/evaluations/{evaluacion}/report-versions`
- Escribe: `POST /api/evaluations/{evaluacion}/reports/{informe}/drafts`, `POST /api/reports/{version}/{accion}`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | TEXT | no | PK1 | operativo |  |
| `evaluation_id` | TEXT | no |  | operativo |  |
| `kind` | TEXT | no |  | operativo |  |
| `version` | INTEGER | no |  | operativo |  |
| `state` | TEXT | no |  | operativo |  |
| `partial` | INTEGER | no |  | operativo |  |
| `content` | TEXT | no |  | hallazgo | Informe completo en JSON: hallazgos, evidencias y rutas del código. |
| `sha256` | TEXT | no |  | operativo |  |
| `created_by` | TEXT | no |  | personal |  |
| `created` | TEXT | no |  | operativo |  |
| `submitted_by` | TEXT | sí |  | personal |  |
| `submitted` | TEXT | sí |  | operativo |  |
| `reviewed_by` | TEXT | sí |  | personal |  |
| `reviewed` | TEXT | sí |  | operativo |  |
| `justification` | TEXT | no |  | personal | Texto libre del revisor. |
| `published_by` | TEXT | sí |  | personal |  |
| `published` | TEXT | sí |  | operativo |  |

### `run_checks`

Controles elegidos para la evaluación.

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `checks` | TEXT | no |  | configuracion |  |

### `run_commands`

Comandos congelados que ejecuta cada motor en la evaluación.

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `commands` | TEXT | no |  | configuracion |  |
| `trial` | INTEGER | no |  | operativo |  |

### `run_labels`

Nombre de la fuente y rama con que se muestra la evaluación.

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `source_name` | TEXT | no |  | codigo-fuente |  |
| `branch` | TEXT | no |  | codigo-fuente |  |

### `run_retries`

Relación entre una evaluación y su reintento.

- Retención y borrado: Se borra con la evaluación (padre o hijo).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.
- Índices: `sqlite_autoindex_run_retries_2` (único, child_id)

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `parent_id` | TEXT | no | PK1 | operativo |  |
| `child_id` | TEXT | no |  | operativo |  |

### `run_selection`

Motores elegidos para la evaluación.

- Retención y borrado: Se borra con la evaluación (`POST /api/evaluations/{evaluacion}/delete`, `data.delete_evaluation`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `evaluation_id` | TEXT | no | PK1 | operativo |  |
| `motors` | TEXT | no |  | configuracion |  |

### `scan_members`

Pertenencia de cada evaluación a un lanzamiento (raíz, perfil y política).

- Retención y borrado: No se borra al borrar la evaluación.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.
- Índices: `scan_members_root` (root)

Endpoints:

- No determinado por ruta.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `eid` | TEXT | no | PK1 | operativo |  |
| `root` | TEXT | no |  | operativo |  |
| `profile` | TEXT | no |  | configuracion |  |
| `policy` | TEXT | no |  | configuracion |  |

### `scan_profiles`

Perfiles de análisis definidos por los usuarios.

- Retención y borrado: Se borra a pedido (`save_profile` con `delete`) si ninguna programación lo usa.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.
- Índices: `sqlite_autoindex_scan_profiles_2` (único, name)

Endpoints:

- Lee: `GET /api/v3/variants`
- Escribe: `POST /api/v3/profiles`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | TEXT | no | PK1 | operativo |  |
| `name` | TEXT | no |  | configuracion |  |
| `description` | TEXT | no |  | configuracion |  |
| `selection` | TEXT | no |  | configuracion |  |

### `scan_variants`

Variantes de análisis (plantilla, parámetro y si bloquean).

- Retención y borrado: No se borra: se desactiva (`active=0`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.
- Índices: `sqlite_autoindex_scan_variants_2` (único, template, name)

Endpoints:

- Lee: `GET /api/v3/variants`
- Escribe: `POST /api/v3/variants`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | TEXT | no | PK1 | operativo |  |
| `template` | TEXT | no |  | configuracion |  |
| `name` | TEXT | no |  | configuracion |  |
| `parameter` | TEXT | no |  | configuracion |  |
| `included` | INTEGER | no |  | configuracion |  |
| `blocking` | INTEGER | no |  | configuracion |  |
| `active` | INTEGER | no |  | configuracion |  |
| `creator` | TEXT | no |  | personal |  |
| `created` | TEXT | no |  | operativo |  |

### `schedules`

Programaciones de análisis recurrentes con el pedido congelado en `payload`.

- Retención y borrado: Se borra a pedido (`POST /api/v3/schedule-delete`); las pausadas se conservan.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo. El `payload` lleva el alias del secreto de lectura, no su valor.

Endpoints:

- Lee: `GET /api/v3/schedules`
- Escribe: `POST /api/v3/schedules`, `POST /api/v3/schedule-pause`, `POST /api/v3/schedule-resume`, `POST /api/v3/schedule-delete`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | TEXT | no | PK1 | operativo |  |
| `owner` | TEXT | no |  | personal |  |
| `payload` | TEXT | no |  | codigo-fuente | JSON: origen, rama, controles, comandos e imágenes; sin secretos. |
| `cadence` | TEXT | no |  | configuracion |  |
| `anchor` | TEXT | no |  | operativo |  |
| `due` | TEXT | no |  | operativo |  |
| `state` | TEXT | no |  | operativo |  |
| `version` | INTEGER | no |  | operativo |  |
| `last_run` | TEXT | sí |  | operativo |  |
| `note` | TEXT | no |  | operativo |  |

### `sessions`

Sesiones web abiertas (una fila por cookie vigente).

- Retención y borrado: Vencen a las `SESSION_HOURS` horas; se purgan al abrir otra sesión (`auth.open_session`) y al validar una vencida.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: El token no se guarda: solo su hash SHA-256 (`token_hash`). El resto, en claro.
- Índices: `ix_sessions_user` (username)

Endpoints:

- Escribe: `POST /api/session`, `POST /api/session/logout`, `GET /api/oidc/callback`
- La lee toda ruta que exige sesión, al validar la cookie.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `token_hash` | TEXT | no | PK1 | credencial | Hash SHA-256 del token de la cookie. |
| `username` | TEXT | no |  | personal |  |
| `created` | TEXT | no |  | operativo |  |
| `expires` | TEXT | no |  | operativo |  |
| `last_seen` | TEXT | no |  | operativo |  |

### `settings`

Ajustes clave/valor de avisos e inteligencia de amenazas.

- Retención y borrado: Se sobrescribe. No se borra.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo. La clave `avisos_webhook` guarda solo la referencia `boveda:omega-avisos-webhook`; la URL del webhook va cifrada con age en la bóveda. Sin bóveda (Docker local) queda la URL en claro.

Endpoints:

- Lee: `GET /api/settings/avisos`, `GET /api/settings/inteligencia`
- Escribe: `POST /api/settings/avisos`, `POST /api/settings/inteligencia`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `key` | TEXT | no | PK1 | configuracion | Nombre parecido a un secreto: Nombre del ajuste, no una clave criptográfica. |
| `value` | TEXT | no |  | credencial | Mixto: la clave `avisos_webhook` guarda una referencia a la bóveda o, sin bóveda, una URL HTTPS que suele llevar un token. |
| `updated` | TEXT | no |  | operativo |  |
| `updated_by` | TEXT | no |  | personal |  |

### `storage_settings`

Ajustes de almacenamiento y de hosts permitidos para las pruebas curl.

- Retención y borrado: Se sobrescribe. No se borra.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/settings/almacenamiento`, `GET /api/curls/ajustes`
- Escribe: `POST /api/settings/almacenamiento`, `POST /api/curls/ajustes`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `key` | TEXT | no | PK1 | configuracion | Nombre parecido a un secreto: Nombre del ajuste, no una clave criptográfica. |
| `value` | TEXT | no |  | configuracion |  |

### `users`

Cuentas locales y de SSO con su rol, su contraseña y su segundo factor.

- Retención y borrado: No se borra: una cuenta se desactiva (`active=0`).
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Contraseña: PBKDF2-HMAC-SHA256 con sal propia (`salt`, `pw_hash`, `iterations`). `totp_secret`: cifrado con age (`age-v1:`) si el Core tiene identidad age montada; en claro si no la tiene (modo local, el Core avisa al arrancar). `recovery`: lista de hashes SHA-256 de los códigos de recuperación.

Endpoints:

- Lee: `GET /api/users`, `GET /api/session`
- Escribe: `POST /api/users`, `POST /api/users/{usuario}`, `POST /api/session`, `POST /api/session/password`, `POST /api/session/mfa/setup`, `POST /api/session/mfa/enable`, `POST /api/session/mfa/disable`, `GET /api/oidc/callback`
- Además la leen el inicio de sesión y la validación de permisos de toda ruta con sesión.

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `username` | TEXT | no | PK1 | personal |  |
| `display` | TEXT | no |  | personal |  |
| `role` | TEXT | no |  | operativo |  |
| `salt` | TEXT | no |  | credencial | Sal PBKDF2 por usuario. |
| `pw_hash` | TEXT | no |  | credencial | Hash PBKDF2-HMAC-SHA256 en hexadecimal. |
| `iterations` | INTEGER | no |  | operativo |  |
| `active` | INTEGER | no |  | operativo |  |
| `failures` | INTEGER | no |  | operativo |  |
| `locked_until` | TEXT | sí |  | operativo |  |
| `created` | TEXT | no |  | operativo |  |
| `updated` | TEXT | no |  | operativo |  |
| `source` | TEXT | no |  | operativo | `local` o el proveedor de SSO. |
| `external_id` | TEXT | sí |  | personal | Identificador del usuario en Entra ID. |
| `must_change` | INTEGER | no |  | operativo |  |
| `totp_secret` | TEXT | sí |  | credencial | Cifrado con age si hay identidad; en claro si no. |
| `totp_enabled` | INTEGER | no |  | operativo | Nombre parecido a un secreto: Indicador 0/1 de que el usuario activó el segundo factor. |
| `totp_last` | INTEGER | no |  | operativo | Nombre parecido a un secreto: Contador del último intervalo TOTP aceptado, para impedir su reuso; no permite generar códigos. |
| `recovery` | TEXT | no |  | credencial | Hashes SHA-256, no los códigos. |

### `v3_check_defaults`

Controles marcados por defecto (una sola fila).

- Retención y borrado: Se sobrescribe.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/v3/controls`
- Escribe: `POST /api/v3/controls`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | INTEGER | no | PK1 | operativo |  |
| `value` | TEXT | no |  | configuracion |  |

### `v3_git_policy`

Proveedores de Git permitidos (una sola fila).

- Retención y borrado: Se sobrescribe.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.

Endpoints:

- Lee: `GET /api/v3/git-providers`
- Escribe: `POST /api/v3/git-providers`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | INTEGER | no | PK1 | operativo |  |
| `providers` | TEXT | no |  | configuracion |  |

### `v3_pipeline_tokens`

Token de CI de cada repositorio, para consultar el resultado desde un pipeline.

- Retención y borrado: Se borra al revocar (`POST /api/v3/pipeline-token`); rotar lo reemplaza.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Solo se guarda el hash SHA-256 (`digest`); el token se muestra una sola vez.
- Índices: `sqlite_autoindex_v3_pipeline_tokens_2` (único, digest)

Endpoints:

- Lee: `GET /api/v3/pipeline`
- Escribe: `POST /api/v3/pipeline-token`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `repository` | TEXT | no | PK1 | operativo |  |
| `digest` | TEXT | no |  | credencial | SHA-256 del token. |
| `created` | TEXT | no |  | operativo |  |

### `validaciones_dinamicas`

Validaciones DAST de un hallazgo (método, ruta y evidencia HTTP).

- Retención y borrado: Se reemplaza al guardar y se borra con la evaluación.
- Respaldo: Sí: `omega/respaldo.py` copia toda la base con la API de backup de SQLite.
- Protección en reposo: Texto plano en SQLite, sin cifrado de campo.
- Índices: `validaciones_dinamicas_eval` (evaluation_id)

Endpoints:

- Lee: `GET /api/evaluations/{evaluacion}/dast`
- Escribe: `POST /api/evaluations/{evaluacion}/dast`

| Columna | Tipo | Nulo | Clave | Clasificación | Notas |
|---|---|---|---|---|---|
| `id` | TEXT | no | PK1 | operativo |  |
| `evaluation_id` | TEXT | no |  | operativo |  |
| `hallazgo` | TEXT | no |  | hallazgo |  |
| `estado` | TEXT | no |  | hallazgo |  |
| `motivo` | TEXT | sí |  | hallazgo |  |
| `metodo` | TEXT | sí |  | hallazgo |  |
| `ruta` | TEXT | sí |  | codigo-fuente |  |
| `estado_http` | INTEGER | sí |  | hallazgo |  |
| `fragmento` | TEXT | sí |  | hallazgo | Hasta 300 caracteres de la respuesta HTTP. |
| `imagen` | TEXT | sí |  | operativo |  |
| `commit_sha` | TEXT | sí |  | codigo-fuente |  |
| `registrado_en` | TEXT | no |  | operativo |  |
| `archivo` | TEXT | sí |  | codigo-fuente |  |
| `linea` | INTEGER | sí |  | codigo-fuente |  |
| `detalle_estado` | TEXT | sí |  | hallazgo |  |
