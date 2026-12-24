# Pruebas curl: guía de operación

Para el admin. El diseño completo está en [curls-adhoc-diseno.md](curls-adhoc-diseno.md) y la política de red en [curls-evaluacion-red.md](curls-evaluacion-red.md).

## Cargar una prueba

1. Declarar los hosts permitidos globales en Ajustes → Pruebas curl (permiso `ajustes`). Es la lista maestra: una prueba solo puede apuntar a un subconjunto.
2. En Ajustes → Pruebas curl, elegir el nodo del catálogo (institución, producto, componente o repositorio) y pegar el curl tal cual. El analizador acepta lo habitual (comillas mezcladas, `\` de continuación, `curl.exe`) y muestra las advertencias de lo que ignora.
3. Elegir los hosts de la prueba, la severidad (por defecto `media`) y el criterio de aceptación.
4. Usar «Ejecutar en seco» para ver el resultado y la captura antes de dejarla vigente.

Una prueba cargada en un nodo superior aplica a todos los repositorios que cuelgan de él. Cada cambio crea una revisión nueva; borrar es una baja lógica.

## Criterio de aceptación

El criterio es un conjunto de aserciones combinables (estado, cabeceras, cuerpo, JSON, tiempos, etc.; catálogo en la sección 5.1 del diseño). Una prueba de varios pasos puede extraer valores de un paso para usarlos en el siguiente. Cada paso termina con uno de tres veredictos:

| Veredicto | Significado | Hallazgo |
|---|---|---|
| `cumple` | Se cumplió el criterio. | Ninguno. Queda como evidencia de control aprobado. |
| `no_cumple` | Una aserción falló. | Regla `curl-prueba`, con la severidad de la prueba y la primera aserción fallida. |
| `error` | No se pudo ejecutar (red, host no permitido, secreto faltante, límite). | Hallazgo informativo. |

## Hosts globales y confirmación

Agregar un host abre la red de todas las pruebas, así que `POST /api/curls/ajustes` exige `confirmar_hosts_nuevos` con exactamente los hosts agregados. La pantalla los muestra y pide confirmar. Quedan dos registros de auditoría: `curls.hosts` (lista completa) y `curls.hosts.agregados` (solo los nuevos). Quitar hosts no pide confirmación.

Los hosts internos solo se admiten si además están en `OMEGA_DESTINOS_INTERNOS`. El Core envía esa lista al gate OPA, que exceptúa únicamente a esos hosts y solo de los rangos privados RFC1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16). Loopback (127.0.0.0/8, ::1), link-local y metadata (169.254.0.0/16) y el resto de las redes reservadas quedan bloqueados aunque se declaren.

Solo se aceptan URL `https://`: el gate rechaza el http plano («la URL debe usar https://»), también para hosts declarados.

## Secretos

Los secretos no van en el curl: se escribe `${SECRETO:alias}` y el Core resuelve el alias desde la bóveda al ejecutar. El alias tiene el mismo formato que en la bóveda: `[a-z0-9][a-z0-9._-]{1,62}` (minúsculas, números, punto, guion o guion bajo; de 2 a 63 caracteres). Una variable común es `${nombre}` con `[a-z][a-z0-9_]{0,31}`. Todo `${...}` que no sea uno de estos dos (en la URL, las cabeceras, el cuerpo, aunque esté entre comillas, y en los criterios) se rechaza con un 400 al crear o cambiar la prueba, y un marcador sin resolver nunca se envía al servidor: el paso queda en `error`. Para que un alias sirva a una prueba curl debe tener:

- `kind`: `header_token`, `api_key`, `basic_auth` o `generic`.
- `source_match`: `curl` o `*`.

Si el alias no existe o no cumple, se trata como faltante y el paso queda en `error`. Todo valor extraído de una respuesta se trata como secreto, salvo que la extracción diga `"secreto": false`. La evidencia sale con tapado total (sin prefijo).

## Red

El Worker pide la ejecución al Core y el Core es el único que sale a los hosts declarados. Worker hacia Core (8080) ya viene en los manifiestos (`worker-core-red.yaml`) y en la red `worker-core` de Compose; plataforma tiene que habilitar, por cada host global, DNS y TCP desde el Core. Detalle y ejemplos en [curls-evaluacion-red.md](curls-evaluacion-red.md). Sin pruebas cargadas no hay tráfico nuevo.

## Cuándo corren

Las pruebas no son un motor de `engines.CHECKS` ni se activan por separado: corren en toda evaluación de un repositorio que tenga pruebas vigentes. No existe un interruptor por prueba ni por evaluación (decisión D8, pendiente de confirmar). Límites: 2 en paralelo, 120 s por prueba, 600 s por evaluación.

## Qué ve el usuario

- **En la evaluación:** los resultados por prueba y paso, con la captura SVG, y la cobertura «Pruebas HTTP ad-hoc». Una prueba que no cumple genera un hallazgo con la severidad de la prueba y no cambia el estado de la evaluación. Solo una prueba que no pudo ejecutarse (error de red, tiempo agotado, secreto faltante) deja la evaluación parcial y la cobertura «Pruebas HTTP ad-hoc» sin evidencia.
- **En el informe HTML:** la captura SVG en línea, ya tapada y verificada. El total de capturas por informe tiene un tope agregado de 4 MB (`MAX_SVG_INFORME`; cada una admite hasta 2 MB): las que ya no entran se omiten con el aviso «Capturas omitidas» y siguen disponibles por la API.
- **En el PDF:** la misma evidencia como texto (el PDF no dibuja imágenes) y un aviso que remite al informe HTML.
- **En la API:** `GET /api/evaluations/{evaluacion}/curls` (resultados tapados, sin la imagen) y `GET /api/evaluations/{evaluacion}/curls/{prueba}/captura.svg`.

## Cuando una prueba no pudo ejecutarse

Una prueba que no pudo correr (red cerrada, Core inalcanzable, tiempo agotado, secreto sin cargar) queda con veredicto `error` y un hallazgo informativo. La severidad no se sube: si la red todavía no está abierta, todas las evaluaciones del objeto quedarían bloqueadas. En cambio el hecho se hace visible:

- La evaluación sale `parcial` y la cobertura «Pruebas HTTP ad-hoc» queda `sin_evidencia`.
- La API de análisis e informes trae `curls_no_ejecutadas` (cuántas pruebas no corrieron). Con un valor mayor que 0 la cobertura es incompleta y el riesgo no las refleja.
- El motivo del riesgo del resumen (HTML, PDF y JSON) dice «N pruebas HTTP no pudieron ejecutarse (cobertura incompleta)» y el informe completo muestra la métrica «Pruebas HTTP sin ejecutar». Las limitaciones lo repiten.
- El hallazgo informativo nombra la severidad declarada de la prueba («severidad declarada: critica»).

El gate OPA (`policies/omega_gate.rego`) no recibe `coverage` ni `status` en su entrada (solo el manifiesto de la corrida y los hallazgos), y las pruebas curl corren después de él, dentro de la evaluación. Por eso un error no cuenta como cumplida ni bloquea el gate (salvo `error_cuenta_incumplimiento`, ver «Verificación y parámetros por prueba»); los códigos de salida y los umbrales no cambian. Una prueba `bloqueante` que no cumple sí lo rechaza.

## Variables de las pruebas

OMEGA completa sola, con el escaneo en curso (o, en una ejecución en seco, el último del repositorio), estas variables, que se escriben `${nombre}` en el curl y en las condiciones y no se declaran:

| Variable | Valor |
|---|---|
| `repo`, `componente`, `producto`, `institucion` | nombre del nodo del catálogo |
| `url` | URL del repositorio sin credenciales ni query |
| `ruta` | ruta de esa URL sin barra inicial ni `.git` (por ejemplo `grupo/api`) |
| `rama` | rama escaneada (`master`, `develop`...) |
| `commit` | commit escaneado |
| `lenguaje`, `lenguaje_sonar` | lenguaje principal detectado, y su clave en SonarQube (`py`, `js`...) |
| `evaluacion` | id de la evaluación |
| `fecha` | fecha de la evaluación (`AAAA-MM-DD`) |

La IP, el host y el puerto del servidor se escriben literales en el curl, y los secretos como `${SECRETO:alias}` (valor en la bóveda). Al guardar, una variable que no sea del sistema ni esté declarada en la prueba es un error: no hay variables manuales por nodo. El editor muestra la lista con el valor de ejemplo del último escaneo del repositorio (`GET /api/objetos/{objeto}/curls-sistema`).

**Migración.** Al actualizar, las variables manuales que existían (tabla `curl_variables`, que se elimina) se escriben como literal en las pruebas que las usaban cuando el valor es inequívoco (el del nodo de la prueba o el del ancestro más cercano); la prueba queda con una revisión nueva (`creada_por` `migracion`) y la anterior se conserva. Si no se puede (el valor solo existe en nodos de abajo, o tiene caracteres que romperían el curl) la prueba no se toca y `GET /api/curls` trae `avisos_migracion` con la prueba, la variable y los nodos; la pantalla los muestra hasta que se corrija la prueba. Si el nombre o el valor parecen un secreto (token, clave, contraseña), el valor no se migra ni se escribe en ningún aviso: hay que cargarlo en la bóveda y usar `${SECRETO:alias}`. Las variables que ninguna prueba usaba quedan en los avisos con su nodo, sin el valor si parece un secreto. Una variable de nodo con un nombre que ahora es del sistema (`url`, `ruta`, `evaluacion`, `fecha`) se escribe literal como las demás. Si el curl migrado apunta a un host fuera de `hosts_permitidos`, un aviso lo indica (la lista no se amplía sola).

**Gate.** Una prueba bloqueante rechaza la evaluación en OPA si no cumple y también si no se pudo ejecutar (red, tiempo, TLS, error): un servicio caído no desactiva el control. El mensaje cita la prueba (`curl:<id>:<paso>:<huella>` o `curl:<id>:error`). Solo una excepción aprobada la deja pasar.

## Verificación y parámetros por prueba

Cada prueba es una fila con **Editar**, **Ejecutar** y **Borrar**. Editar abre el formulario de esa prueba con su método y URL (dentro del curl), cabeceras, cuerpo, pasos y verificación; el JSON completo queda como opción avanzada.

La verificación de cada paso es una o más condiciones que se cumplen todas (criterio `todas`): código HTTP (uno o una lista), cuerpo que contiene o no contiene un texto o una regex, campo JSON (`$.a.b`, `$.a[0].b`) igual, distinto, que contiene, que existe o con una longitud, cabecera presente o con un valor, y tiempo máximo en milisegundos. Las 18 pruebas de SonarQube traen la suya.

| Parámetro | Valor por defecto | Efecto |
|---|---|---|
| `severidad` (`critica`, `alta`, `media`, `baja`) | `media` | severidad del hallazgo si la prueba no cumple |
| `bloqueante` | no | si no cumple, el gate OPA rechaza la evaluación (`policies/omega_gate.rego`, regla «prueba curl bloqueante no cumple»), con cualquier umbral y salvo excepción aprobada. Si no es bloqueante, sale como hallazgo y la evaluación sigue |
| `error_cuenta_incumplimiento` | no | un error de conexión, de tiempo o de TLS cuenta como incumplimiento (con la severidad y el bloqueo de la prueba). Si no, la prueba queda «no ejecutada» como hallazgo informativo y la evaluación parcial. Los errores de política (gate OPA, host no permitido) y los secretos faltantes no cuentan nunca |

El informe HTML y el PDF muestran la severidad de cada prueba y marcan las bloqueantes («BLOQUEANTE»).

## Clasificación de datos

`esperado`, `obtenido` y la captura SVG pueden traer parte de la respuesta del servicio probado (500 caracteres por aserción, 16 KiB de cuerpo y cabeceras por paso, con los secretos tapados). Se clasifican como `personal` (posible) en `docs/seguridad/inventario-datos-api.md`. Los ve cualquier rol con permiso `leer` y alcance sobre la evaluación, incluido el auditor.

## Plantillas (SonarQube)

`omega/curls/plantillas/sonarqube.json` trae 18 pruebas, una por llamada a la API de SonarQube que usa `sonar_evidencias.sh` (token, versión, edición, proyecto, quality gate, análisis, vulnerabilidades graves y bajas, hotspots, perfiles y reglas). Se cargan desde Ajustes → Pruebas curl → **Catálogo de pruebas**: elegir la plantilla, tildar las pruebas, el nodo donde se aplican y el host real del servicio (si el host es nuevo, la pantalla pide confirmarlo y lo suma a los hosts globales). Sin pantalla, desde el Core (en desa, namespace `omega-system-desa`):

```bash
kubectl -n omega-system exec deploy/omega-core -- python3 -m omega.curls.importar \
  --plantilla sonarqube --objeto cat-... --host sonar.banco.local --agregar-host
```

- `--agregar-host` suma el host a los permitidos globales (es la confirmación); sin él, el host tiene que estar ya cargado en Ajustes.
- Correrlo de nuevo no duplica: saltea las pruebas que ya existen con el mismo nombre en el nodo.
- Cada prueba es una sola llamada a la API y se edita con «Editar» en la lista (curl, descripción, severidad, hosts y condiciones).
- Variables del sistema: ver «Variables de las pruebas». La clave del proyecto es `${producto}.${repo}`.
- Antes de ejecutar: cargar el token en la bóveda con el alias `sonar-token` (`kind` `header_token`, `source_match` `curl`) y escribir el host de SonarQube. Las pruebas 13, 15 y 17 tienen dos pasos: el primero toma la clave del primer perfil de calidad del proyecto (`$.profiles[0].key`) y el segundo la usa; si el proyecto usa otro perfil, editá la prueba.
- Diferencias con el script: solo la rama principal, el primer perfil de calidad del proyecto, sin `-k` (la CA interna tiene que estar en el bundle del Core), la antigüedad del análisis y el umbral de 95 % de cobertura quedan como evidencia y no como criterio (la prueba 17 exige 0 reglas vigentes desactivadas).
