# Reglas de lógica de negocio (heurística)

OMEGA incluye 74 reglas propias de Semgrep para fallas de lógica de negocio en Spring (Java y Kotlin), ASP.NET Core, Express/NestJS, Flask/FastAPI, Gin/GORM, Laravel y Rails. Viven en `motores/semgrep/reglas.yml`, con el prefijo `omega-negocio-`, y son originales: no se copió ni adaptó ninguna regla del registro de Semgrep (licencia Semgrep Rules License). Usan solo Semgrep Community Edition.

## Cobertura heurística

Las reglas buscan patrones sintácticos dentro de un mismo archivo y de una misma función. No conocen el modelo de negocio, las políticas de autorización de la aplicación ni el código de otros archivos. Cada regla lleva `metadata.cobertura: heuristica` y `confidence: LOW`. Un hallazgo es una pista para revisar, y la ausencia de hallazgos no prueba que la lógica esté bien. Para el flujo de datos entre archivos ver [evaluacion-opengrep.md](evaluacion-opengrep.md).

## Decisión de diseño: parte de SAST, sin control nuevo

La cobertura de C# (commits `1cbc451` y `921cac2`) sumó el control `dataflow` porque el análisis taint se activa y se interpreta aparte, y porque limita su alcance a un lenguaje (`CHECK_LANGUAGES`). La lógica de negocio no tiene ese motivo:

- Son reglas de patrón en el mismo archivo `reglas.yml`, que se copia a `/reglas/omega.yml` en la imagen (Dockerfile) y corre con el mismo comando de Semgrep. No hace falta otro archivo ni otro `--config`, así que el manifiesto de `omega.engines` y el cálculo de `--config` por índice en `scan_command` no cambian.
- Un control nuevo obligaría a tocar `CHECKS`, `control_library.INFO`, `backlog` y los tests que cuentan controles, sin sumar una capacidad que el usuario pueda apagar por separado.
- Los hallazgos salen en el mismo SARIF de SAST. Se distinguen por el prefijo del id (`omega-negocio-`), el CWE y la marca de cobertura heurística.

Si más adelante se necesita encenderlas y apagarlas por separado (por ejemplo por el ruido), la salida es mover estas reglas a un archivo aparte con su control, siguiendo el camino de `dataflow`.

## Reglas por clase y framework

| Clase (CWE) | Spring (java) | ASP.NET Core (csharp) | Express (js, ts) | NestJS (ts) | Flask/FastAPI (py) | Gin/GORM (go) | Spring en Kotlin (kt) | Laravel (php) | Rails (rb) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Autorización ausente (862) | `authz-ausente`, `permitall-sensible` | `authz-ausente` (MVC, Web API y Minimal APIs), `anonimo-sensible` | `authz-ausente` | `authz-ausente` | `authz-ausente` | `authz-ausente` | `authz-ausente`, `permitall-sensible` | `authz-ausente` | `authz-ausente` |
| IDOR/BOLA (639) | `idor` | `idor` | `idor` | `idor` | `idor` | `idor` | `idor` | `idor` | `idor` |
| Mass assignment (915) | `mass-assignment` | `mass-assignment` | `mass-assignment` | `mass-assignment` | `mass-assignment` | `mass-assignment` | `mass-assignment` | `mass-assignment` | `mass-assignment` |
| Precio o cantidad del cliente (472) | `precio-cliente`, `precio-cliente-cuerpo` | `precio-cliente` | `precio-cliente` | `precio-cliente` | `precio-cliente` | `precio-cliente` | `precio-cliente`, `precio-cliente-cuerpo` | `precio-cliente` | `precio-cliente` |
| Carrera (362) | `carrera` | `carrera` | `carrera` | usa la de js | `carrera` | `carrera` | `carrera` | `carrera` | `carrera` |
| Salto de estado (841) | `salto-estado` | `salto-estado` | `salto-estado` | usa la de js | `salto-estado` | `salto-estado` | `salto-estado` | `salto-estado` | `salto-estado` |
| JWT alg none (347) | `jwt-alg-none` | `jwt-alg-none` | `jwt-alg-none` | | `jwt-alg-none` | `jwt-alg-none` | `jwt-alg-none` | `jwt-alg-none` | `jwt-alg-none` |
| JWT secreto fijo (798) | `jwt-secreto-fijo` | `jwt-secreto-fijo` | `jwt-secreto-fijo` | `jwt-secreto-fijo` | `jwt-secreto-fijo` | `jwt-secreto-fijo` | `jwt-secreto-fijo` | `jwt-secreto-fijo` | `jwt-secreto-fijo` |

Los ids completos son `omega-negocio-<prefijo>-<regla>` con prefijo `java`, `csharp`, `js`, `ts`, `py`, `go`, `kt`, `php` o `rb`. Total: 10 java, 9 csharp, 8 js (también aplican a TypeScript), 5 ts (solo NestJS), 8 py, 8 go, 10 kt, 8 php y 8 rb. Kotlin suma `permitall-sensible` y `precio-cliente-cuerpo` igual que Java. Las reglas de Python, Go, Kotlin, PHP y Ruby se probaron solo con Semgrep: la segunda pasada con Opengrep usa las mismas reglas y se queda con lo que Semgrep encontró si alguna no se parsea. La validación de firma deshabilitada en C# ya la cubre `omega-csharp-jwt-validacion-deshabilitada`.

## Qué detecta cada regla

- **Autorización ausente.** Acciones `DELETE`, `PUT` y `PATCH` sin `@PreAuthorize`, `@Secured` o `@RolesAllowed` (Spring), sin `[Authorize]` en el método ni la clase (ASP.NET), con `MapDelete`, `MapPut` o `MapPatch` sin `RequireAuthorization`, sin `@UseGuards` (NestJS) o rutas de Express sin ningún middleware. También `permitAll()` explícito y `[AllowAnonymous]` en rutas de escritura con nombres sensibles.
- **IDOR/BOLA.** El identificador de la ruta va a `findById`, `FindAsync`, `findOne` y similares en una acción que no recibe ni consulta al usuario autenticado.
- **Mass assignment.** Parámetros `@RequestBody` o `@ModelAttribute` (Spring), `[FromBody]` (ASP.NET) y `@Body()` (NestJS) cuyo tipo parece una entidad (`*Entity`, `Usuario`, `User`, `Cuenta`, `Account`, `Rol`, `Role`), `TryUpdateModelAsync` sin lista de propiedades, y `Object.assign(modelo, req.body)`, `Modelo.create(req.body)` y similares.
- **Precio o cantidad del cliente.** Parámetros o campos del cuerpo con nombres como `precio`, `monto`, `total`, `descuento` o `cantidad` que se copian al pedido sin recalcular.
- **Carrera.** Una comparación sobre `saldo`, `stock`, `cantidad` o similares seguida de un guardado, sin `@Transactional`, bloqueo, `BeginTransaction`, `lock` ni transacción de Sequelize o Mongoose.
- **Salto de estado.** Una asignación de `estado` o `status` con un valor del cuerpo sin ningún `if` previo que lea el estado actual.
- **JWT.** `Algorithm.none()`, `SignatureAlgorithm.NONE`, `SecurityAlgorithms.None`, `algorithm: 'none'` o `'none'` en la lista de algoritmos, y secretos de firma como literales en `signWith`, `HMAC256`, `jwt.sign`, `SymmetricSecurityKey` o `JwtModule.register`.

## Falsos positivos y negativos esperables

Falsos positivos:

- La autorización puede estar en otra capa (filtro global, `SecurityFilterChain`, `FallbackPolicy`, `app.use(requireAuth)` o `router.use`). Las reglas de autorización ausente no la ven.
- Los alta que usan `PUT` o `DELETE` con rutas públicas por diseño.
- IDOR: acciones que obtienen al usuario de otra forma (un servicio inyectado, un contexto de petición propio) y filtran después. También recursos públicos por diseño.
- Mass assignment: tipos con nombres que terminan en `Entity` o `User` pero que son DTOs.
- Precio y cantidad: campos que el cliente puede mandar legítimamente (por ejemplo una cantidad que después se valida contra el stock).
- Carrera: comparaciones sobre campos con esos nombres que no son un recurso compartido, o bloqueo optimista con `@Version` (no se reconoce y se marca igual).
- Salto de estado: la validación puede estar en una máquina de estados o en un método llamado antes de la asignación.

Falsos negativos:

- Solo se reconocen los nombres y las formas de código listados. Un identificador copiado a una variable intermedia, una entidad con otro nombre o un repositorio propio no se detectan.
- No hay análisis entre archivos: una entidad JPA declarada en otro archivo no se reconoce salvo por su nombre.
- La carrera entre dos peticiones por una restricción de unicidad, o por cualquier lectura y escritura repartidas en varios métodos, queda fuera.
- Los patrones de Express asumen los nombres `app`, `router`, `server` o `api`, y el parámetro `req`.

## Pruebas

`tests/test_reglas_negocio.py` corre Semgrep real sobre `tests/fixtures_negocio/` (`Spring.java`, `AspNet.cs`, `express.js` y `nest.ts`). Cada archivo tiene una parte vulnerable, con las líneas anotadas como `ESPERA <regla>`, y otra segura después de la marca `--- SEGURO`. La prueba exige `errors == []`, que cada línea anotada tenga su hallazgo, que no haya hallazgos fuera de lo anotado ni en la parte segura, y que todas las reglas `omega-negocio-` se ejerciten al menos una vez.
