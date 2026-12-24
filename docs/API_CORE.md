# API del Core de OMEGA

**Fuente:** tabla `RUTAS` en `omega/api.py` (139 entradas). La página se mantiene a mano; `tests/test_docs_api_core.py` falla si no coincide con la tabla (rutas, métodos y cantidad).

**Especificación viva:** `GET /api/openapi.json` (OpenAPI 3.0.3, generada desde `RUTAS`). Panel de Swagger en **Ajustes → Priorización y servicio**, visible solo para el rol admin y en solo lectura (sin «Try it out»).

**Inventario de datos:** `python3 -m omega.openapi inventario` genera `docs/seguridad/inventario-datos-api.md` (campos de entrada y salida de cada endpoint, con su clasificación) y `python3 -m omega.openapi especificacion` genera `docs/api/openapi.json`. Ambos se versionan; `tests/test_inventario_datos_api.py` falla si se editan los esquemas y no se regeneran.

**Inventario de la base:** `python3 -m omega.inventario_bd` genera `docs/seguridad/inventario-datos-bd.md` (tablas y columnas de SQLite con su clasificación, retención, respaldo y protección en reposo) y `python3 -m omega.inventario_bd --verificar` comprueba que lo versionado coincide. `tests/test_inventario_bd.py` falla si una columna queda sin clasificar. Para regenerar todo: `python3 -m omega.openapi especificacion`, `python3 -m omega.openapi inventario` y `python3 -m omega.inventario_bd`.

## Cómo se autoriza cada ruta

El despacho aplica, en este orden, antes de llamar al handler: sesión, permiso, alcance del lector y CSRF. Todo POST y PATCH exige la cabecera CSRF, salvo los internos. Ninguna protección depende de la posición de una ruta.

| Acceso | Quién la usa |
|---|---|
| `publico` | Cualquiera: páginas estáticas, `/salud`, versión, ingreso y SSO. |
| `interno` | Jobs de los motores, con la credencial de la evaluación (`/internal/...`). |
| `ci_o_leer` | Pipeline de CI, con su token. |
| `leer`, `evaluar`, `ajustes`, `usuarios`, `auditoria`, `catalogo`, `arquitectura`, `aprobar` | Usuario con sesión y el permiso de su rol. |

Un lector sin asignaciones no ve datos (#171). El permiso `aprobar` hoy solo habilita el envío a DefectDojo; se renombra cuando se defina la compuerta del pipeline.

## Rutas

### Públicas y de sistema

| Método | Ruta | Descripción |
|---|---|---|
| GET | `/salud` | Estado del Core |
| GET | `/api/version` | Versión de OMEGA y motores habilitados |
| GET | `/`, `/v2`, `/v3` | Páginas de la web |
| GET | `/v3/app.js`, `/v3/style.css`, `/v3/profiles.js`, `/v3/pipeline.js`, `/v3/dast.js`, `/v3/arquitectura.js`, `/v3/administracion.js`, `/v3/reglas.js`, `/v3/diagramas.css` | Recursos de la web |

### Sesión e ingreso

| Método | Ruta | Acceso | Descripción |
|---|---|---|---|
| GET | `/api/session` | publico | Usuario de la sesión actual |
| POST | `/api/session` | publico | Iniciar sesión con usuario y contraseña locales |
| POST | `/api/session/logout` | publico | Cerrar la sesión |
| POST | `/api/session/password` | publico | Cambiar la contraseña propia (obligatorio en el primer ingreso del admin inicial) |
| POST | `/api/session/mfa/setup` | publico | Iniciar el alta de la verificación en dos pasos (TOTP) propia |
| POST | `/api/session/mfa/enable` | publico | Confirmar el código TOTP y recibir los códigos de recuperación |
| POST | `/api/session/mfa/disable` | publico | Desactivar la verificación en dos pasos propia |
| GET | `/api/oidc/status` | publico | Estado del ingreso con Entra ID |
| GET | `/api/oidc/login` | publico | Iniciar el ingreso con Entra ID (redirección) |
| GET | `/api/oidc/callback` | publico | Regreso desde Entra ID |
| GET | `/api/settings/sso` | ajustes | Configuración de SSO |
| POST | `/api/settings/sso` | ajustes | Guardar la configuración de SSO |

### Usuarios, auditoría y documentación de la API

| Método | Ruta | Acceso | Descripción |
|---|---|---|---|
| GET | `/api/users` | usuarios | Usuarios y roles |
| POST | `/api/users` | usuarios | Crear un usuario local |
| POST | `/api/users/{usuario}` | usuarios | Cambiar rol, estado o contraseña, o desactivar la verificación en dos pasos |
| POST | `/api/v3/users/{usuario}/scope` | usuarios | Asignar productos y colecciones a un lector |
| GET | `/api/audit` | auditoria | Registro de auditoría |
| GET | `/api/openapi.json` | ajustes | Especificación OpenAPI |
| GET | `/v3/api`, `/v3/swagger.js`, `/v3/swagger.css`, `/v3/vendor/swagger-ui/*` | ajustes | Panel de Swagger (solo admin) |

### Ajustes de integraciones (los tokens van a Secrets y nunca se devuelven)

| Método | Ruta | Acceso | Descripción |
|---|---|---|---|
| GET | `/api/settings/defectdojo` | leer | Configuración del envío a DefectDojo, sin el token |
| POST | `/api/settings/defectdojo` | ajustes | Guardar la configuración de DefectDojo |
| GET | `/api/settings/avisos` | ajustes | Canal de salida de los avisos críticos (solo el host del webhook) |
| POST | `/api/settings/avisos` | ajustes | Configurar o quitar el webhook de los avisos críticos |
| POST | `/api/settings/defectdojo/token` | ajustes | Cargar o quitar el token de DefectDojo (Secret) |
| GET | `/api/boveda` | evaluar | Alias de la bóveda del entorno con su último test; nunca valores (`?source_type=` filtra los compatibles) |
| POST | `/api/boveda` | ajustes | Definir o rotar un secreto de la bóveda; el valor se cifra y no vuelve |
| POST | `/api/boveda/{alias}/{probar\|borrar}` | ajustes | Probar (git ls-remote para git_token; formato para el resto) o borrar con confirmación |
| POST | `/api/opa/simular` | ajustes | Simular el gate anti-SSRF de OPA sobre un pedido curl, sin enviarlo |
| GET | `/v3/novedades.json` | leer | Últimos PRs incluidos en la versión desplegada (lista generada al construir; sin ella, `disponible: false`) |
| GET | `/api/admin/imagenes` | ajustes | Imágenes de los motores fijadas por @sha256 |
| GET | `/api/admin/promocion` | ajustes | PR de promoción desa → main abiertos |
| POST | `/api/admin/promocion` | ajustes | Abrir el PR de promoción desa → main |
| GET | `/api/settings/inteligencia` | leer | Estado de las bases KEV y EPSS |
| POST | `/api/settings/inteligencia` | ajustes | Activar o desactivar la inteligencia de explotación |
| POST | `/api/settings/inteligencia/refresh` | ajustes | Actualizar ahora las bases KEV y EPSS |
| GET | `/api/settings/bases` | ajustes | Estado de las bases offline de Trivy, Grype y OSV: último pedido por motor y fecha del lote |
| POST | `/api/settings/bases/actualizar` | ajustes | Encolar la actualización de una base (`{"motor": "trivy"}`); la corre el Worker con Jobs aislados |
| GET | `/api/settings/almacenamiento` | ajustes | Uso del volumen de fuentes y retención vigente |
| POST | `/api/settings/almacenamiento` | ajustes | Cambiar los días de retención de las fuentes |
| POST | `/api/settings/almacenamiento/limpiar` | ajustes | Simular (sin ejecutar) o liberar las fuentes vencidas |
| GET | `/api/v3/git-providers` | leer | Proveedores Git habilitados (`providers`) y dominios del despliegue (`hosts`) |
| POST | `/api/v3/git-providers` | ajustes | Elegir los proveedores Git habilitados |

### Catálogo y arquitectura

| Método | Ruta | Acceso | Descripción |
|---|---|---|---|
| GET | `/api/catalog` | leer | Instituciones, productos, componentes y repositorios |
| POST | `/api/catalog` | catalogo | Agregar un nodo al catálogo |
| POST | `/api/catalog/collections` | catalogo | Importar una colección de repositorios |
| POST | `/api/v3/production-branch` | catalogo | Fijar la rama productiva de un repositorio |
| GET | `/api/v3/repositories/{repositorio}/{architecture\|diagrams}` | leer | Arquitectura o diagramas de un repositorio |
| GET | `/api/architectures/{repositorio}` | leer | Arquitectura validada |
| POST | `/api/architectures/{repositorio}` | arquitectura | Guardar una revisión de la arquitectura |
| POST | `/api/architectures/{repositorio}/reconcile` | arquitectura | Conciliar la arquitectura con una evaluación |

### Evaluaciones

| Método | Ruta | Acceso | Descripción |
|---|---|---|---|
| GET | `/api/evaluations` | leer | Listado de evaluaciones |
| POST | `/api/evaluations` | evaluar | Crear una evaluación |
| GET | `/api/evaluations/{evaluacion}` | leer | Detalle de una evaluación |
| POST | `/api/evaluations/{evaluacion}/cancel` | evaluar | Cancelar una evaluación |
| POST | `/api/evaluations/{evaluacion}/delete` | ajustes | Eliminar una evaluación finalizada con confirmación |
| GET | `/api/evaluations/{evaluacion}/normalized` | leer | Hallazgos normalizados y priorizados |
| GET | `/api/evaluations/{evaluacion}/reports/{ejecutivo\|tecnico\|remediacion}` | leer | Informe en HTML, PDF o JSON |
| GET | `/api/avisos` | leer | Avisos de hallazgos críticos sin marcar como vistos |
| POST | `/api/avisos/{evaluacion}/visto` | evaluar | Marcar como visto el aviso de una evaluación |
| POST | `/api/evaluations/{evaluacion}/reports/{ejecutivo\|tecnico\|remediacion}/drafts` | borrador | Congelar una versión del informe como borrador |
| GET | `/api/reports` | leer | Versiones de informe (filtros `evaluation` y `state`) |
| GET | `/api/evaluations/{evaluacion}/report-versions` | leer | Versiones de informe de una evaluación (respeta el alcance del lector) |
| GET | `/api/reports/{version}` | leer | Versión con su contenido congelado y registro de aprobación |
| GET | `/api/reports/{version}/{html\|pdf}` | leer | Versión en HTML o PDF con el registro editorial |
| POST | `/api/reports/{version}/{submit\|review\|publish}` | borrador | Enviar a revisión (analista); aprobar o rechazar con cuatro ojos y publicar exigen `aprobar` |
| GET | `/api/evaluations/{evaluacion}/artifacts/{motor}` | leer | Evidencia cruda de un motor |
| GET | `/api/evaluations/{evaluacion}/runtime-contract` | leer | Contrato de ejecución y procedencia |
| GET | `/api/evaluations/{evaluacion}/gate` | ci_o_leer | Resultado de la compuerta para el pipeline |
| GET | `/api/evaluations/{evaluacion}/opa` | leer | Decisión del gate OPA (policies/omega_gate.rego) para una evaluación (`?fail_on=`, por omisión alta) |
| GET | `/api/evaluations/{evaluacion}/defectdojo` | leer | Envíos a DefectDojo y datos que faltan |
| POST | `/api/evaluations/{evaluacion}/defectdojo` | aprobar | Enviar los hallazgos a DefectDojo |
| GET | `/api/evaluations/{evaluacion}/defectdojo/resumen` | leer | Vista previa de lo que se enviaría |
| GET | `/api/evaluations/{evaluacion}/dast` | leer | Resultados de la validación dinámica (DAST) de la evaluación |
| POST | `/api/evaluations/{evaluacion}/dast` | evaluar | Importar resultados DAST y registrar su procedencia |
| GET | `/api/evaluations/{evaluacion}/curls` | leer | Resultados de las pruebas curl de la evaluación, por prueba y paso (todo tapado, sin la imagen) |
| GET | `/api/evaluations/{evaluacion}/curls/{prueba}/captura.svg` | leer | Captura SVG de una prueba curl (ya tapada y verificada), con CSP de archivo y `nosniff` |

### Flujo v3 (planes, programaciones, controles y tableros)

| Método | Ruta | Acceso | Descripción |
|---|---|---|---|
| GET | `/api/v3/evaluations` | leer | Evaluaciones para las pantallas v3 |
| GET | `/api/v3/overview` | leer | Panel general |
| POST | `/api/v3/dashboard` | leer | Datos del tablero para una selección |
| GET | `/api/v3/findings-search` | leer | Buscar hallazgos |
| GET | `/api/v3/backlog` | leer | Backlog de cobertura (funciones sin herramienta) |
| GET | `/api/v3/pipeline` | leer | Historial de evaluaciones del pipeline |
| POST | `/api/v3/pipeline-token` | ajustes | Emitir o revocar el token de CI de un repositorio |
| GET | `/api/v3/variants` | leer | Variantes y perfiles de escaneo |
| POST | `/api/v3/variants` | ajustes | Guardar una variante de escaneo |
| POST | `/api/v3/variant-preview` | leer | Vista previa del comando de una variante |
| POST | `/api/v3/profiles` | ajustes | Guardar un perfil de escaneo |
| GET | `/api/v3/controls` | leer | Biblioteca de controles |
| POST | `/api/v3/controls` | ajustes | Guardar los controles por defecto |
| GET | `/api/controles/reglas` | leer | Catálogo de reglas SAST con su estado efectivo |
| PATCH | `/api/controles/reglas` | ajustes | Cambiar el estado de una regla SAST o de una categoría OWASP |
| POST | `/api/v3/controls/{control}/test` | evaluar | Probar el comando editado de un control. Para cdxgen, Semgrep, Trivy y Trivy fs acepta también un comando libre (2 a 40 palabras de `A-Za-z0-9_@%+=:,./-`) que debe empezar con el binario de la imagen del motor; solo vale en la prueba, no se guarda |
| POST | `/api/v3/controls/{control}/command` | ajustes | Guardar el comando editado de un control |
| POST | `/api/curls/analizar` | ajustes | Analizar un curl pegado, sin guardarlo ni ejecutarlo |
| GET | `/api/curls/ajustes` | ajustes | Hosts permitidos globales de las pruebas curl |
| POST | `/api/curls/ajustes` | ajustes | Cambiar los hosts permitidos globales de las pruebas curl |
| GET | `/api/curls` | leer | Todas las pruebas curl, de cualquier nodo del catálogo, , las variables del sistema disponibles y los avisos de la migración de variables |
| GET | `/api/objetos/{objeto}/curls-sistema` | ajustes | Variables que OMEGA completa sola en las pruebas curl de un nodo, con el valor de ejemplo del último escaneo de sus repositorios |
| GET | `/api/curls/plantillas` | ajustes | Catálogo de pruebas curl listas para cargar (plantillas como SonarQube) |
| POST | `/api/objetos/{objeto}/curls-plantilla` | ajustes | Cargar en un nodo las pruebas elegidas de una plantilla; un host nuevo exige `confirmar_hosts_nuevos` |
| GET | `/api/objetos/{objeto}/curls` | leer | Pruebas curl de un nodo del catálogo (institución, producto, componente o repositorio) |
| POST | `/api/objetos/{objeto}/curls` | ajustes | Crear una prueba curl |
| GET | `/api/objetos/{objeto}/curls/{prueba}` | leer | Leer una prueba curl |
| POST | `/api/objetos/{objeto}/curls/{prueba}` | ajustes | Reemplazar una prueba curl (revisión nueva) |
| POST | `/api/objetos/{objeto}/curls/{prueba}/borrar` | ajustes | Borrar una prueba curl |
| POST | `/api/objetos/{objeto}/curls/{prueba}/ejecutar` | evaluar | Ejecutar en seco una prueba curl. El cuerpo admite `repositorio` (obligatorio si la prueba es de un nodo superior: el repositorio contra el que corre) y `variables` (valores para las fijas que declara la prueba; las del catálogo las completa OMEGA). La respuesta incluye `resultado`: 1 si se cumplió, 0 si no |
| POST | `/api/v3/inspect` | evaluar | Preparar una fuente desde un ZIP o tar.gz |
| POST | `/api/v3/inspect-git` | evaluar | Preparar una fuente desde un repositorio Git |
| POST | `/api/v3/revise-technologies` | evaluar | Corregir las tecnologías detectadas |
| POST | `/api/v3/launch` | evaluar | Lanzar una evaluación desde el plan de análisis |
| POST | `/api/v3/repeat` | evaluar | Repetir una evaluación |
| GET | `/api/v3/schedules` | evaluar | Programaciones del usuario |
| POST | `/api/v3/schedules` | evaluar | Crear o modificar una programación |
| POST | `/api/v3/schedule-pause` | evaluar | Pausar una programación |
| POST | `/api/v3/schedule-resume` | evaluar | Reanudar una programación |
| POST | `/api/v3/schedule-delete` | evaluar | Borrar una programación |

### Internas (las usan los Jobs de los motores y el Worker)

| Método | Ruta | Acceso | Descripción |
|---|---|---|---|
| GET | `/internal/input/{evaluacion}` | interno | Fuente a analizar (ZIP) para el Job |
| GET | `/internal/artifact/{evaluacion}/{motor}` | interno | SBOM (`cdxgen`) o SARIF (`semgrep`) de la evaluación, para los motores que dependen de ellos |
| POST | `/internal/result/{evaluacion}/{motor}` | interno | Resultado de un motor |
| POST | `/internal/curls/{evaluacion}` | interno | Pedido del Worker para ejecutar las pruebas curl de la evaluación en el Core (ver [curls-evaluacion-red.md](curls-evaluacion-red.md)) |

## Resultados DAST

`GET /api/evaluations/{evaluacion}/dast` devuelve `evaluation_id`, el último detalle en `resultados`, `total`, los seis contadores de `resumen`, `cobertura` e `historial`. La cobertura indica `con_veredicto`, `aplicables` y `pendientes` según los [estados documentados](../README.md#alcance-de-dast).

El historial devuelve hasta diez resúmenes, del más nuevo al más antiguo, con `registrado_en`, `origen` (`api` o `motor`), `actor` y `sha256`. La huella corresponde al artefacto original del motor o al JSON importado serializado con claves ordenadas, caracteres no ASCII escapados y sin espacios entre campos. El historial omite los fragmentos de evidencia. Los datos anteriores a la migración 8 pueden carecer de origen registrado.

`POST /api/evaluations/{evaluacion}/dast` requiere permiso `evaluar` y un objeto con `resultados`, una lista de hasta 200 elementos. Cada elemento requiere un identificador `hallazgo` único de hasta 200 caracteres y un `estado` válido. Para `inconcluso`, `no_aplicable` y `error_tecnico` también se exige un `motivo` con contenido. OMEGA toma el actor de la sesión. Evitá incluir credenciales o datos personales en la evidencia.

Una carga válida reemplaza el detalle anterior incluso si la lista está vacía. Devuelve `evaluation_id`, `total`, `resumen` y `cobertura`. La importación no altera el artefacto que usa CI. Una carga rechazada conserva el detalle anterior.
