# Reglas Opengrep de endpoints sin autenticación

Reglas propias de OMEGA, escritas a mano, en `motores/opengrep/reglas-auth/<lenguaje>.yml`. Marcan endpoints HTTP que no muestran ningún control de autenticación o autorización en el código: ASP.NET Core, Spring, Express, FastAPI, Flask y Django REST framework. Estado: **informativas**; el motor las ejecuta desde el PR de activación (ver "Secuencia de activación").

Es análisis estático archivo por archivo. Un hallazgo significa "este endpoint no muestra autenticación en su archivo", no "este endpoint es público": la autenticación suele configurarse en otro archivo.

## Qué detecta

Ids `omega-auth-<lenguaje>-<tema>`. Metadata por regla: `category`, `cwe`, `owasp`, `lenguaje`, `confidence` (igual a `omega_confianza`, necesario porque el análisis solo baja la confianza con la etiqueta SARIF `LOW CONFIDENCE`, ver `opengrep-reglas-llm.md`), `omega_severidad`, `omega_confianza`, `omega_fuente: omega-propias`, `omega_estado: informativa`, `omega_taint: false`, `technology`. Todas con `severity: INFO`.

| Regla | OWASP | CWE | Confianza | Qué marca |
|---|---|---|---|---|
| `csharp-controlador-sin-autorizacion` | A01, A07 | 306, 862 | LOW | Acción `[HttpGet/Post/Put/Delete/Patch]` pública de una clase con `[ApiController]` o `[Route]`, sin `[Authorize]`/`[AllowAnonymous]` en la acción ni `[Authorize]` en la clase. Se omiten clases que heredan de una base cuyo nombre indica autorización (`*Authorized*`, `*Autorizado*`, `*Secure*`, `*Protected*`). |
| `csharp-allowanonymous` | A07 | 306 | LOW | `[AllowAnonymous]` explícito en una acción o clase. Es inventario de endpoints públicos. |
| `csharp-minimal-api-sin-autorizacion` | A01, A07 | 306, 862 | LOW | `MapGet/MapPost/MapPut/MapDelete/MapPatch` sin `.RequireAuthorization()` en la cadena, sin `[Authorize]` en la lambda y sin `RequireAuthorization` sobre el `MapGroup` (en la misma cadena o en una sentencia posterior sobre la variable del grupo). |
| `java-controlador-sin-autorizacion` | A01 | 862, 306 | LOW | Método `@Get/Post/Put/Delete/Patch/RequestMapping` de un `@RestController`/`@Controller` sin `@PreAuthorize`/`@Secured`/`@RolesAllowed`/`@PermitAll` en el método ni en la clase. |
| `java-permitall-amplio` | A01, A07 | 306, 285 | MEDIUM | `anyRequest().permitAll()` o `antMatchers/mvcMatchers/requestMatchers("/**")` (o `"/*"`) con `permitAll()`. |
| `javascript-express-ruta-sin-autenticacion` | A01, A07 | 306, 862 | LOW | `app/router/server/api/*Router.get/post/put/delete/patch("ruta", ...)` sin un middleware de autenticación conocido en los argumentos y sin `use(<auth>)` previo en el mismo bloque. JS y TS. |
| `python-fastapi-ruta-sin-autenticacion` | A01, A07 | 306, 862 | LOW | Ruta `@router.get/post/...` en un archivo que importa FastAPI, sin `Depends/Security` de seguridad, sin parámetro tipado `Current*`/`*Auth*`/`*Token*` ni `dependencies=[...]` (en la ruta o en el `APIRouter(...)`/`FastAPI(...)` del archivo). |
| `python-flask-ruta-sin-autenticacion` | A01, A07 | 306, 862 | LOW | `@app/bp.route/get/post/...` en un archivo que importa Flask, sin decorador de autenticación (`login_required`, `jwt_required`, `auth.login_required`, `token_required`, `roles_required`...) ni `@before_request` previo en el archivo. |
| `python-drf-allowany` | A01, A07 | 306, 862 | MEDIUM | `permission_classes = [AllowAny]` (o `permissions.AllowAny`, tupla, o `@permission_classes([AllowAny])`). |

A01 = A01:2021 Broken Access Control. A07 = A07:2021 Identification and Authentication Failures.

## Conteo

| Lenguaje | Reglas | A01 | A07 | CWE-306 | CWE-862 | CWE-285 |
|---|---|---|---|---|---|---|
| C# | 3 | 2 | 3 | 3 | 2 | 0 |
| Java | 2 | 2 | 1 | 2 | 1 | 1 |
| JavaScript/TypeScript | 1 | 1 | 1 | 1 | 1 | 0 |
| Python | 3 | 3 | 3 | 3 | 3 | 0 |
| **Total** | **9** | **8** | **8** | | | |

Confianza: 2 MEDIUM (`java-permitall-amplio`, `python-drf-allowany`) y 7 LOW.

## Qué NO detecta

- **csrf().disable()**: ya lo cubre `ogr-java-spring-csrf-disabled` (`reglas-owasp/java.yml`, CWE-352). No se duplica. Un test lo comprueba.
- **DRF sin `permission_classes`**: una vista sin `permission_classes` es pública solo si `REST_FRAMEWORK['DEFAULT_PERMISSION_CLASSES']` no exige autenticación, y eso vive en `settings.py`. No es fiable a nivel de archivo, así que solo se reporta `AllowAny` explícito.
- **Rutas encadenadas de Express** (`router.route('/x').get(...)`), controladores definidos con clases de `routing-controllers`/NestJS (`@Get()` con `@UseGuards`), `@WebFilter` y filtros servlet.
- **Spring WebFlux funcional** (`RouterFunction`), Razor Pages (`[AllowAnonymous]` en `PageModel` sí se inventaría, pero las páginas sin `[Authorize]` no se reportan) y gRPC.
- Flask: vistas basadas en clases (`MethodView`, `decorators = [login_required]`) y `Flask-RESTful`.
- FastAPI: seguridad aplicada en `include_router(..., dependencies=[...])` desde otro archivo, o en middleware.
- Autorización a nivel de objeto (IDOR, BOLA): requiere flujo de datos y contexto de negocio.

## Límite de la heurística de archivo y proyecto

Opengrep evalúa cada archivo por separado. Por eso:

- **ASP.NET Core `FallbackPolicy`**: las Minimal APIs se silencian si el mismo archivo registra `AddAuthorization(... FallbackPolicy ...)` (lambda de expresión o de bloque) o `SetFallbackPolicy(...)` antes de las rutas. Es lo habitual en `Program.cs`. El caso de controladores en otros archivos no se silencia: una `FallbackPolicy` en `Program.cs` no se ve desde `PedidosController.cs`. Tampoco se ve `app.MapControllers().RequireAuthorization()`.
- **Spring `SecurityFilterChain` / `WebSecurityConfigurerAdapter`**: se declaran en una clase `@Configuration` distinta de los controladores. La regla de controladores no puede silenciarse por proyecto. En un proyecto con seguridad global generará ruido (ver WebGoat en las mediciones). Alternativa para el PR de activación: que `omega/engines.py` o el análisis descarte `omega-auth-java-controlador-sin-autorizacion` cuando el repositorio contenga `SecurityFilterChain`, o bajar su prioridad a informativa en el informe.
- **Express**: `app.use(<auth>)` en `server.ts` no protege rutas definidas en `routes/*.ts`. Una ruta se considera protegida solo si lleva el middleware en sus argumentos o si hay un `use(<auth>)` antes en el mismo bloque del mismo archivo. Un middleware se reconoce por nombre (`auth`, `jwt`, `loggedin`, `protect`, `verifytoken`, `guard`, `passport`, `session`, `deny`, `isadmin`, `isaccounting`, `iscustomer`, `role`, sin distinguir mayúsculas), por lo que un middleware propio con otro nombre se reportará. El nombre solo cuenta en los argumentos intermedios (entre la ruta y el handler final) y solo si el argumento es un identificador, una propiedad (`auth.required`) o una llamada (`security.isAdmin()`). El handler final y el cuerpo de funciones inline no silencian la ruta: `app.get('/a', (req, res) => res.json(req.session.data))` y `app.get('/b', authorsController.list)` se reportan. Un middleware intermedio con nombre parecido (`authorsController.list` antes del handler) sigue silenciando la ruta.
- **FastAPI**: un `APIRouter(dependencies=[...])` definido en el mismo archivo y antes de las rutas silencia las rutas. Si el router se crea con la dependencia en otro archivo, o se aplica en `include_router`, se reportan.
- **Flask**: un `@before_request` previo en el archivo silencia las rutas posteriores sin verificar que haga autenticación.
- **Rutas públicas por diseño**: Express, Flask y FastAPI omiten rutas cuyo path contiene `login`, `logout`, `signin`, `signup`, `register`, `health`, `ping`, `forgot`, `recover`, `reset` o `password`. Es una decisión medida (ver mediciones): esas rutas son públicas en casi todo proyecto y dominaban el ruido. No se aplica a C# ni a Java.

## Falsos positivos esperados

- Endpoints públicos legítimos (catálogos, páginas de inicio, documentación, registro de usuarios con otro nombre de ruta, webhooks). Se reportan para que alguien confirme que son públicos a propósito.
- Autorización aplicada fuera del archivo: grupo de rutas con `RequireAuthorization()` en el llamador (`app.MapOrdersApiV1().RequireAuthorization()` en eShop), `app.use('/ruta', auth)` en el archivo principal, `SecurityFilterChain` global, `include_router(dependencies=...)`.
- Aplicaciones web con vistas HTML (Spring MVC `@Controller`, petclinic) donde la protección es global.
- En ASP.NET Core se reporta aunque el proyecto defina `FallbackPolicy` en otro archivo.

## Mediciones

`opengrep scan --config motores/opengrep/reglas-auth --json --quiet --jobs 2` sobre tarballs de `codeload.github.com` (rama principal, `HEAD`), sin errores de reglas. Se reporta el resultado final; entre paréntesis, el conteo antes de corregir falsos positivos.

| Objetivo | Lenguaje | Hallazgos | Por regla |
|---|---|---|---|
| jerryhoff/WebGoat.NET | C# (WebForms) | 0 | (ninguna: sin controladores ni Minimal APIs) |
| dotnet-architecture/eShopOnWeb | C# | 9 (12) | minimal-api 4 (7), allowanonymous 5 |
| dotnet/eShop | C# | 34 | minimal-api 30, allowanonymous 4 |
| spring-projects/spring-petclinic | Java | 17 | controlador-sin-autorizacion 17 |
| WebGoat/WebGoat | Java | 318 | controlador-sin-autorizacion 318 |
| juice-shop/juice-shop | TS | 4 (6) | express-ruta-sin-autenticacion 4 (19 errores de parseo en `data/static/codefixes`, no son de las reglas) |
| gothinkster/node-express-realworld-example-app | TS | 2 (3) | express-ruta-sin-autenticacion 2 |
| fastapi/full-stack-fastapi-template | Python | 1 (5) | fastapi-ruta-sin-autenticacion 1 |
| miguelgrinberg/microblog | Python (Flask) | 1 (6) | flask-ruta-sin-autenticacion 1 |
| gothinkster/django-realworld-example-app | Python (DRF) | 4 | drf-allowany 4 |

Revisión a mano:

- **eShopOnWeb**: los 4 `minimal-api` restantes son `GET` de catálogo públicos de `PublicApi`, que son públicos por diseño. Los `allowanonymous` son páginas de Identity (login, registro, confirmar correo), una acción de `UserController` con `[Authorize]` y `[AllowAnonymous]` a la vez (contradicción real que conviene revisar) y un servicio gRPC. 0 controladores marcados: todos llevan `[Authorize]`.
- **eShop**: 16 de los 30 son `CatalogApi` (público por diseño). 6 son `Ordering.API`, falso positivo del límite de archivo: el grupo recibe `RequireAuthorization()` del llamador. Los de `Webhooks.API` y `WebhookClient` dependen de `MapGroup` configurado en otro archivo. `OpenApi.Extensions.cs` es una redirección pública.
- **spring-petclinic**: 17 verdaderos en el sentido de la regla (la aplicación no usa Spring Security) y esperados en una aplicación de demostración.
- **WebGoat**: 318 por controlador. WebGoat declara `WebSecurityConfig` con seguridad global, así que casi todos son ruido por el límite de archivo. Es el caso que motiva la alternativa descrita arriba.
- **juice-shop**: 4 restantes. `/metrics` sin protección en `server.ts` y su variante del reto en `data/static/codefixes` son verdaderos positivos (el reto trata exactamente de eso). `routes/dataErasure.ts` (2) se protege con `app.use` en `server.ts`: falso positivo por límite de archivo.
- **realworld (Express)**: `POST /users` es el registro (público por diseño) y `GET /` es el estado de la API.
- **full-stack-fastapi-template**: el único restante es `POST /private/users/` (`private.py`, solo se monta en entorno local). Es un hallazgo real a revisar.
- **microblog**: el restante es `POST /api/users` (alta de usuario, público por diseño).
- **django-realworld**: los 4 `AllowAny` son registro, login, listado de artículos y perfil, todos públicos a propósito.

Falsos positivos corregidos durante la medición:

1. Express: rutas con `security.denyAll()`, `security.isAdmin()` (juice-shop) no se reconocían. Se amplió la lista de nombres de middleware (`deny`, `isadmin`, `isaccounting`, `iscustomer`, `role`).
2. Express, Flask y FastAPI: rutas de login, registro, recuperación de contraseña y salud dominaban el ruido (FastAPI 5 a 1, Flask 6 a 1, juice-shop 6 a 4 junto con el punto 1). Se omiten por nombre de ruta.
3. C# Minimal APIs: `[Authorize(Roles = ...)]` sobre la lambda (eShopOnWeb, 3 hallazgos) no se reconocía. Se usa `pattern-not-regex` sobre `[Authorize` porque Opengrep no parsea atributos en lambdas como patrón.
4. C# Minimal APIs: grupos creados con `MapGroup(...).HasApiVersion(...).RequireAuthorization()` y `RequireAuthorization()` en una sentencia posterior sobre la variable del grupo quedaban reportados. Se agregaron ambos patrones.
5. C# controladores: `class $C : $BASE` como excepción anulaba la regla en todos los controladores (heredan de `ControllerBase`). Se limitó a bases con nombre de autorización.
6. Express (revisión): la regex de middleware se aplicaba a cualquier argumento, incluido el handler final y el texto de funciones inline, y ocultaba rutas como `app.get('/b', authorsController.list)` (falsos negativos). Se restringió a argumentos intermedios con forma de identificador, propiedad o llamada. Las mediciones de juice-shop (4) y realworld (2) no cambian.

## Secuencia de activación

El primer PR agregó las reglas, los fixtures, los tests, el empaquetado en la imagen (`/reglas/auth/`) y la validación offline en el workflow. El PR de activación fijó el digest y el comando, y el motor las ejecuta.

1. PR con las reglas (hecho, #517). El workflow de la imagen valida `--config /reglas/auth` junto a owasp, llm y flujos.
2. Se publica la imagen del motor con `/reglas/auth/` (hecho).
3. PR de activación (hecho): fija el digest nuevo en `omega/extended_lock.json` y agrega `--config /reglas/auth` al comando de `omega/engines.py`. Decidir ahí qué hacer con `java-controlador-sin-autorizacion` en proyectos con `SecurityFilterChain`, y registrar el cambio de contrato en `docs/seguridad/opengrep-integracion.md`.

## Tests

`tests/test_opengrep_reglas_auth.py`: metadata completa, `severity: INFO`, ids únicos y sin solape, un fixture positivo y uno negativo por regla (`tests/fixtures_auth/<lenguaje>/`, anotaciones `ruleid:`/`ok:`), validación con el binario local (se omiten si no está instalado), empaquetado en el `Dockerfile` y en el workflow, y que el comando del motor las carga.
