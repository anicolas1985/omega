# Pruebas «curl» ad hoc: diseño

Estado: etapas 1 a 5 hechas y etapa 6 (documentación) con este cambio. El detalle está en «Estado real» al final de esta sección. Las rutas de borrado y ejecución son `POST .../borrar` y `POST .../ejecutar` porque el Core solo despacha GET y POST. Código y mensajes en español rioplatense, solo biblioteca estándar de Python 3.12. Para operar la función, ver [curls-operacion.md](curls-operacion.md); para la red, [curls-evaluacion-red.md](curls-evaluacion-red.md).

## 1. Objetivo y principio de maleabilidad

El admin puede cargar, por objeto evaluado, una o más pruebas «curl»: un pedido HTTP (o una cadena de pedidos) escrito como curl, con un criterio de aceptación. OMEGA ejecuta la prueba contra hosts que el admin declaró, evalúa el criterio, genera un hallazgo si no se cumple y muestra la evidencia como una imagen en el informe, igual que hoy se muestran los secretos tapados.

«Maleabilidad» significa flexibilidad: el admin pega el curl que ya tiene (de la documentación, de las herramientas de desarrollo del navegador, de Postman) y funciona sin reescribirlo; los criterios son expresivos y se combinan. Esa flexibilidad se da **dentro** de los controles de seguridad, nunca a costa de ellos. La regla de diseño es:

- Lo que se puede aceptar sin riesgo se acepta, aunque el curl lo use de una forma poco común (opciones combinadas, comillas mezcladas, `\` de continuación, `curl.exe`, CRLF).
- Lo inocuo que OMEGA no necesita se acepta e ignora **con advertencia visible**, para que el curl pegado no obligue a editar nada.
- Lo que abre un riesgo se rechaza **antes de ejecutar nada**, con un mensaje que dice qué opción es, por qué y qué cambiar.
- Lo desconocido se rechaza diciendo cuál es la opción y que se puede quitar si no afecta el resultado (ver 4.4).

## 2. Las seis etapas

| Etapa | Contenido | Entregable | Depende de |
|---|---|---|---|
| 1 | Diseño y biblioteca pura | Este documento y el paquete `omega/curls/` sin red ni base: analizador, criterios, variables, extracciones, enmascarado, captura SVG. El cliente seguro se prueba contra un servidor local. | nada |
| 2 | Almacenamiento y API | Tabla de pruebas, rutas CRUD y de ejecución, esquemas Swagger con `x-omega-datos`, inventario y `docs/api/openapi.json` regenerados, auditoría. | 1 |
| 3 | Integración con evaluación y hallazgos | La evaluación ejecuta las pruebas del objeto, guarda el resultado y crea hallazgos cuando el criterio falla. | 2 |
| 4 | Imagen en el informe | Captura SVG de la evidencia en el informe HTML y su equivalente en el PDF. | 3 |
| 5 | Pantalla admin | Alta, edición, prueba en seco, vista previa de la captura, carga de secretos. | 2 |
| 6 | Documentación final | Guía del admin, referencia de opciones y criterios, actualización de `API_CORE.md`, `SECURITY.md` y el inventario. | 1 a 5 |

Reparto de la etapa 1 en el plan de la tarea: FEAT-001 es este documento; FEAT-002 es `omega/curls/analizador.py` y `cliente.py` con extensión de `destinos.py`; FEAT-003 es `criterios.py`, `variables.py`, `enmascarado.py` y `captura.py`.

## Estado real

| Etapa | Estado | Dónde está |
|---|---|---|
| 1. Biblioteca | Hecha | `omega/curls/` (analizador, cliente, criterios, variables, enmascarado, captura) |
| 2. Almacenamiento y API | Hecha | `omega/curls/almacen.py`, tabla `curl_pruebas` con revisiones y baja lógica, rutas en `docs/API_CORE.md` |
| 3. Evaluación y hallazgos | Hecha | `omega/curls/evaluacion.py`, `omega/engines.py` (`_hallazgos_curls`), tabla `curl_resultados` |
| 4. Imagen en el informe | Hecha (HTML con SVG en línea, PDF como texto) | `omega/curls/captura.py`, `omega/web/informe/informe_completo.py`, `omega/reporting.py` |
| 5. Pantalla admin | Hecha | Ajustes → Pruebas curl, y resultados en la evaluación |
| 6. Documentación | Hecha con este cambio | este documento, `curls-operacion.md`, `curls-evaluacion-red.md` |

Cómo quedó construido, donde difiere de la propuesta original:

- **Dónde corren.** Las pruebas corren en el Core (`omega/curls/evaluacion.py`), a pedido del Worker: después de `run_dag`, si hay pruebas aplicables (`hay_pruebas`), el Worker hace `POST /internal/curls/{eid}` con la credencial de la evaluación. El Core es el único que lee la bóveda y el único que sale a los hosts de las pruebas; el Job de motor sigue sin egress ni bóveda. Esto reemplaza lo que decía la sección 11 sobre ejecutar en el Worker. Si el Worker no llega al Core, cada prueba queda con veredicto `error`, la evaluación sale parcial y un hallazgo informativo lo deja a la vista.
- **`curls` no es una entrada de `engines.CHECKS`.** No es un motor con Job: `curls` aparece solo como motor de cobertura («Pruebas HTTP ad-hoc») cuando hay pruebas, y corre en toda evaluación de un repositorio con pruebas vigentes (las del repositorio y las de sus ancestros). No hay un interruptor por evaluación ni por prueba. Esto es la decisión D8 y está **a confirmar con el usuario**.
- **Almacén de secretos.** En lugar del Secret `omega-curls` (9.4, opción A) se usa la bóveda existente (`omega-secrets.enc`): `${SECRETO:alias}` resuelve solo alias con `kind` `header_token`, `api_key`, `basic_auth` o `generic` y `source_match` `curl` o `*`. Cualquier otro se trata como faltante. No cambian manifiestos ni RBAC.
- **Modelo de datos.** Tabla `curl_resultados`, clave primaria `(evaluation_id, prueba_id, paso)`: una fila por paso y una por prueba. Columnas: `revision`, `objeto`, `nombre`, `veredicto` (`cumple`, `no_cumple`, `error`), `motivo`, `asercion`, `esperado`, `obtenido`, `inicio`, `duracion_ms`, `captura_hash`, `captura_svg` y `severidad`. Todo se guarda ya tapado. Se borra con la evaluación, entra en el respaldo y la API la devuelve sin el SVG (la captura se baja aparte).
- **Límites de ejecución.** 2 pruebas en paralelo, 120 s por prueba y 600 s por evaluación. Lo que no alcanza a arrancar queda como `error`, nunca como cumplido.
- **Captura SVG.** `captura.generar` produce el SVG y `captura.es_confiable` lo verifica antes de mostrarlo (informe HTML y `captura.svg`). La verificación no usa `xml.etree` ni otro parser XML: es una lectura con expresiones regulares y una lista blanca de etiquetas y atributos con la forma de cada valor, y exige que el SVG sea exactamente lo que genera `generar`. Se evitó el parser XML por la guardia de ASVS (sin parsers XML en el código propio, riesgo XXE y expansión de entidades). Si falla la verificación, no se muestra la imagen.
- **PDF.** `omega/pdf.py` no dibuja imágenes ni vectores: el PDF lleva la evidencia como texto (estado, cabeceras y cuerpo tapados, aserciones con esperado y obtenido) y un aviso (`AVISO_PDF_CURLS`) que remite al informe HTML y a la API para la imagen.
- **Conclusión sobre vectores.** Se descartó dibujar la captura con operadores vectoriales en el PDF (10.5, opción 2) y rasterizarla (opción 3). Alcanza con el texto; el recuadro vectorial queda como mejora posterior solo si el usuario lo pide.
- **Hallazgos.** Regla `curl-prueba`. Una prueba `no_cumple` genera un hallazgo con la severidad de la prueba; una prueba en `error` genera uno informativo. Si hay pruebas en `error` (no se pudieron ejecutar), la cobertura queda `sin_evidencia` y la evaluación `parcial`; una prueba `no_cumple` no cambia el estado de la evaluación.

Estado de las decisiones D1 a D14 (las tomadas son las de la propuesta salvo que se indique):

| # | Estado | Nota |
|---|---|---|
| D1 | Tomada en parte | Hosts globales por `ajustes` en pantalla, con confirmación de los hosts nuevos (decisión 10). El tope por variable de entorno **no está implementado**: pendiente. |
| D2 | Revisada | El gate OPA (`policies/omega_gate.rego`) exige `https://` en toda prueba: el http plano se rechaza con «la URL debe usar https://», aunque el host esté declarado. El cliente (`cliente.py`) sabe avisar «Conexión sin cifrar (http)», pero ese camino no se alcanza desde el Core mientras el gate siga exigiendo https. |
| D3 | Tomada, distinta de la propuesta | Bóveda existente con `kind` y `source_match`, no un Secret `omega-curls`. |
| D4 | Tomada | Hosts internos solo si están en `OMEGA_DESTINOS_INTERNOS`. El Core pasa esa lista al gate (`internal_hosts`), que exceptúa solo a esos hosts y solo de los rangos RFC1918 (10/8, 172.16/12, 192.168/16). Loopback, link-local y metadata (169.254.0.0/16) siguen bloqueados aunque se declaren. |
| D5 | Tomada | SVG en línea. |
| D6 | Tomada | Texto en el PDF. |
| D7 | Tomada | `media` por defecto, editable por prueba. |
| D8 | **Pendiente de confirmar** | Hoy corre en toda evaluación de un repositorio con pruebas vigentes; no hay interruptor por prueba. |
| D9 | Tomada | Se reutilizan `leer`, `evaluar` y `ajustes`. |
| D10 | Tomada | Solo evidencia truncada y tapada. |
| D11 | Tomada | Sin digest ni NTLM. |
| D12 | Tomada | Regex de `re` con defensas en capas. |
| D13 | Tomada | La retención de la evaluación. |
| D14 | Tomada | `-k` solo por prueba. |

### 2.1 Estructura del paquete

```
omega/curls/
  __init__.py
  analizador.py    texto curl -> lista de pedidos normalizados + advertencias + secretos a cargar
  modelo.py        (no existe: la validación del JSON versionado de una prueba está en variables.py, `validar_prueba`)
  limites.py       constantes de los límites de la sección 8 (las usan analizador, cliente y modelo)
  variables.py     sustitución de ${nombre} y ${SECRETO:nombre}
  cliente.py       ejecución de un pedido con destinos.py; sin shell, sin binario curl
  extracciones.py  (no existe: las extracciones están en variables.py y las rutas JSON y regex acotadas en criterios.py)
  criterios.py     aserciones y combinadores
  enmascarado.py   tapado de cabeceras, cuerpos y valores secretos
  captura.py       evidencia -> SVG
```

Cada módulo es una función pura o casi pura, salvo `cliente.py`, que es el único que abre sockets.

## 3. Modelo de amenazas y controles

Activo a proteger: la red interna y los servicios de OMEGA, los secretos del admin y la integridad de los informes. Atacante considerado: un admin con cuenta legítima pero con cuidado de no tocar infraestructura que no declaró (error humano), un curl pegado desde una fuente no confiable (ingeniería social), y un servidor de destino hostil (respuestas gigantes, redirecciones, contenido que intenta romper el informe).

| # | Amenaza | Control |
|---|---|---|
| A1 | Ejecución de comandos (inyección de shell, `$(...)`, backticks, `;`, `&&`, `\|`, `>`) | Nunca se ejecuta el binario curl ni un shell. El texto se tokeniza con un analizador propio (no `shlex` sobre el shell real) y el resultado es un pedido declarativo. Los operadores y sustituciones se rechazan antes de analizar el resto. |
| A2 | SSRF a red interna o metadata de nube | Cliente propio sobre `omega/destinos.py`: la validación se hace sobre las IP que devuelve el DNS, el socket se abre contra la IP validada (sin rebinding), cada redirección se revalida y la metadata nunca se permite. Una dirección interna solo pasa si está en `OMEGA_DESTINOS_INTERNOS`. |
| A3 | Apuntar a hosts no previstos | Lista **explícita** de hosts permitidos, declarada por el admin (global y por prueba). Un host fuera de la lista se rechaza aunque sea público. Las redirecciones solo siguen hacia hosts de la lista. |
| A4 | Lectura o escritura de archivos del servidor | Se rechazan `@archivo`, `-o`, `-O`, `-T`, `-K`, `--config`, `-D`, `--cacert`, `--cert`, `--key` y similares. `-F` solo acepta texto. No hay opción que toque el disco. |
| A5 | Pasar por un proxy o fijar la resolución | Se rechazan `-x/--proxy`, `--resolve`, `--connect-to`, `--interface`, `--unix-socket` y afines. El cliente ignora las variables `HTTP_PROXY` y `HTTPS_PROXY` (como `destinos.opener`). |
| A6 | Protocolos no web (file, gopher, ftp, dict, ldap, smb) | Solo `http` y `https`. Cualquier otro esquema se rechaza con su nombre. |
| A7 | Texto en claro de secretos en base, logs, errores, API, imagen | El analizador reemplaza `Authorization`, `Cookie`, `-u`, `-b` y parámetros con nombre de credencial por `${SECRETO:nombre}` y devuelve la lista de secretos a cargar. Los valores viven en el almacén de secretos de OMEGA (ver 9.4), nunca en la prueba. El enmascarado actúa de nuevo sobre la evidencia (capa de respaldo). |
| A8 | TLS inseguro | Verificación de certificado siempre activa. `-k/--insecure` solo vale si la prueba tiene `permitir_tls_inseguro: true` (decisión explícita del admin), deja una advertencia visible en la evidencia y un registro en la auditoría. |
| A9 | Agotar recursos (comando enorme, respuesta infinita, tiempo, bucles de redirección, regex catastróficas) | Límites duros de la sección 8, aplicados en el modelo, el cliente y las regex. |
| A10 | XSS o rotura del informe por contenido de la respuesta | La captura es SVG generado por OMEGA; todo texto de la respuesta se escapa y se trunca; no hay scripts, `foreignObject`, enlaces ni recursos externos (sección 10). |
| A11 | Filtrar por la propia evidencia un token extraído (p. ej. de un login) | Todo valor extraído de una respuesta se registra como secreto de ejecución y se tapa por valor en cualquier salida posterior. |
| A12 | Abuso de la función desde una cuenta sin permiso | Rutas con permisos existentes de OMEGA (ver 9.1), CSRF como el resto de la API y auditoría de altas, cambios y ejecuciones. |
| A13 | Cambio de despliegue con la función sin uso | Sin pruebas cargadas no se abre ninguna conexión nueva, no se agregan variables obligatorias ni cambia ningún manifiesto. Los hosts por defecto son una lista vacía. |

El diseño sigue las reglas de `.agents/skills/pilot-security-review`: validar en el borde de confianza, mínimo privilegio, secretos fuera del código y de los logs, parametrización y no concatenación.

## 4. El analizador de curl

Entrada: un texto con uno o varios comandos curl. Salida: lista de pedidos normalizados, lista de advertencias, lista de secretos a cargar (nombre y dónde se usaba, nunca el valor) o un error con el mensaje que explica qué cambiar. Nunca ejecuta nada y no resuelve DNS: es puro.

### 4.1 Tolerancia al pegado (se acepta tal cual)

- Prefijo de consola `$ ` o `> ` al inicio de la línea.
- Continuación de línea con `\` (y `^` o `` ` `` no: son de otros shells y se rechazan con mensaje, ver 4.3).
- Comillas simples, dobles y `$'...'` (con escapes `\n`, `\t`, `\\`, `\'`, `\"`, `\xHH`, `\uHHHH`).
- Varias líneas, saltos CRLF y líneas en blanco entre comandos.
- `curl`, `curl.exe`, `/usr/bin/curl` y mayúsculas del nombre del comando.
- Opciones cortas combinadas: `-sSL`, `-sk`, `-fsSL`, `-XPOST`, `-H"X: y"`, `-d@` no (se rechaza por archivo).
- Opciones largas con valor pegado por `=` o por espacio: `--max-time=5` y `--max-time 5`.
- Abreviaturas únicas de opciones largas de curl **no** se aceptan (ambiguas entre versiones): el mensaje sugiere el nombre completo.
- Un comando o una lista de comandos: separados por salto de línea (cada `curl` que empieza una línea nueva sin `\` previa abre un pedido nuevo). Los separadores `;`, `&&`, `||` y `|` entre comandos se rechazan: se usa un pedido por línea.
- Comentarios `# ...` en línea propia se ignoran.

### 4.2 Opciones aceptadas

Se traducen al pedido normalizado (método, URL, cabeceras, cuerpo, usuario, redirecciones, tiempos).

| Opción | Efecto |
|---|---|
| URL posicional y `--url` | URL del pedido. Debe ser `http` o `https`. Sin esquema se asume `https` y se avisa. |
| `-X`, `--request` | Método. Solo se aceptan GET, HEAD, POST, PUT, PATCH, DELETE y OPTIONS. Otros se rechazan con la lista válida. |
| `-H`, `--header` (varias) | Cabecera. `Nombre:` sin valor la quita; `Nombre;` envía vacía (como curl). Las cabeceras prohibidas de la sección 8.3 se rechazan. `Host` se admite con las condiciones de 8.4. |
| `-d`, `--data`, `--data-raw`, `--data-binary`, `--data-ascii` (varias) | Cuerpo. Varias se concatenan con `&`. Con `--data` y `--data-ascii` se quitan los saltos de línea, como curl. Con cualquier `-d` el método por defecto pasa a POST y el tipo a `application/x-www-form-urlencoded`, como curl. Si el valor empieza con `@` se rechaza (A4); en `--data-raw` el `@` es texto y se acepta. |
| `--data-urlencode` | Formas `contenido`, `=contenido`, `nombre=contenido`. La forma `nombre@archivo` y `@archivo` se rechazan. Se codifica en porcentaje y se concatena con `&`. |
| `-F`, `--form` (varias) | Formulario `multipart/form-data` solo de texto (`campo=valor`). `campo=@archivo` y `<archivo` se rechazan. El límite (boundary) es fijo y determinista para que la evidencia sea reproducible. |
| `--json` | Cuerpo JSON: agrega `Content-Type` y `Accept` `application/json` si no están, y valida que el cuerpo sea JSON. |
| `-u`, `--user` | Se convierte a `Authorization: Basic` con `${SECRETO:...}` (sección 7.2). `usuario:clave` se separa: el usuario queda en la prueba como variable y la clave pasa a secreto. |
| `-A`, `--user-agent` | Cabecera `User-Agent`. |
| `-e`, `--referer` | Cabecera `Referer`. |
| `-b`, `--cookie` | Solo como cadena `a=b; c=d`. Si el valor no contiene `=`, curl lo trata como nombre de archivo: se rechaza. Cada valor pasa a secreto (7.2). |
| `-G`, `--get` | Mueve los `-d` a la query y usa GET. |
| `-I`, `--head` | Método HEAD. |
| `-L`, `--location` | Sigue redirecciones, cada salto revalidado (host permitido, IP validada). Tope por defecto 5. |
| `--max-redirs` | Tope de saltos, acotado a 10. `-1` (sin tope) se rechaza. |
| `--max-time` | Tiempo total del paso, acotado al máximo de 8.2. |
| `--connect-timeout` | Tiempo de conexión, acotado al máximo de 8.2. |
| `--compressed` | Envía `Accept-Encoding: gzip, deflate` y descomprime con tope de tamaño (protección contra bombas de descompresión). |
| `--http1.1` | Fija HTTP/1.1. |
| `--http2`, `--http2-prior-knowledge`, `--http3` | Se ignoran con advertencia (el cliente es HTTP/1.1). Si el servidor no entiende HTTP/1.1 el criterio lo mostrará. |
| `-k`, `--insecure` | Solo con `permitir_tls_inseguro: true` en la prueba (A8). Sin esa activación se rechaza con el mensaje «activá permitir_tls_inseguro en la prueba si realmente necesitás saltear la verificación del certificado». |
| `-s`, `--silent`, `-S`, `--show-error`, `-i`, `--include`, `-v`, `--verbose`, `-f`, `--fail`, `--no-keepalive`, `-N`, `--no-buffer` | Se aceptan y se ignoran sin advertencia: no cambian lo que OMEGA hace ni lo que evalúa (OMEGA siempre muestra cabeceras y estado en la evidencia). Con `-f/--fail` se avisa que el criterio, no la opción, decide el éxito. |

### 4.3 Opciones aceptadas e ignoradas con advertencia (inocuas)

Decisión: curl tiene cientos de opciones; para un pegado fluido se aceptan e ignoran, con una advertencia que nombra la opción, las que solo cambian presentación, reintentos o preferencias de red sin riesgo. La advertencia se guarda con la prueba y se muestra en la pantalla y en la evidencia.

`--http2`, `--http2-prior-knowledge`, `--http3`, `--tcp-nodelay`, `--tcp-fastopen`, `--keepalive-time`, `--no-sessionid`, `--no-alpn`, `--no-npn`, `-4/--ipv4` y `-6/--ipv6` (el cliente elige entre las IP validadas), `--tr-encoding`, `--path-as-is`, `--globoff` y `-g` (OMEGA no expande `{}` ni `[]`), `--retry`, `--retry-delay`, `--retry-max-time`, `--retry-connrefused` (se ejecuta una sola vez: los reintentos esconden fallas), `-#/--progress-bar`, `--no-progress-meter`, `--stderr` no (escribe archivo: rechazada), `-w/--write-out` (se ignora: el criterio expresa lo que se quiere medir), `--styled-output`, `--no-styled-output`, `--ssl-no-revoke`, `--tlsv1.2`, `--tlsv1.3` (mínimos de TLS: no se bajan; ver nota), `--expect100-timeout`, `--no-buffer`.

Nota sobre TLS: el cliente fija TLS 1.2 como mínimo. `--tlsv1.2` y `--tlsv1.3` se aceptan (1.3 se trata como «preferir 1.3» sin forzar). `--tlsv1`, `--tlsv1.0`, `--tlsv1.1`, `--sslv2` y `--sslv3` se rechazan: bajarían la seguridad.

La lista es cerrada. Una opción que no esté en 4.2 ni acá y no esté en 4.4 va a 4.5.

### 4.4 Opciones rechazadas con mensaje

Cada rechazo dice: la opción, la razón y qué hacer. Ninguna se ejecuta parcialmente: si un solo comando de la lista falla, no corre ninguno y el mensaje indica cuál (comando N, línea y columna).

| Grupo | Opciones | Mensaje (resumen) |
|---|---|---|
| Archivos | `@archivo` en `-d`, `--data-binary`, `--data-urlencode`, `--json`, `-F`; `-o/--output`, `-O/--remote-name`, `-T/--upload-file`, `-K/--config`, `-D/--dump-header`, `-c/--cookie-jar`, `--stderr`, `--trace`, `--trace-ascii`, `--trace-time`, `--libcurl`, `--netrc`, `--netrc-file`, `-J`, `--create-dirs`, `-z/--time-cond`, `--etag-save`, `--etag-compare`, `--output-dir`, `--hsts`, `--alt-svc` | «OMEGA no lee ni escribe archivos del servidor. Pegá el contenido en la prueba (en `-d` o `--data-raw`) o cargalo como variable.» |
| Certificados y claves | `--cacert`, `--capath`, `--cert`, `-E`, `--cert-type`, `--key`, `--key-type`, `--pass`, `--crlfile`, `--pinnedpubkey`, `--proxy-cacert` | «OMEGA verifica contra el almacén de confianza del sistema. Para certificados propios pedí al operador que los agregue al despliegue.» |
| Proxy | `-x/--proxy`, `--proxy-user`, `-U`, `--proxytunnel`, `-p`, `--socks4`, `--socks4a`, `--socks5`, `--socks5-hostname`, `--preproxy`, `--noproxy` | «Los proxies cambian el destino real y escapan a la validación SSRF.» |
| Red | `--resolve`, `--connect-to`, `--interface`, `--unix-socket`, `--abstract-unix-socket`, `--local-port`, `--dns-servers`, `--dns-interface`, `--doh-url` | «OMEGA decide la dirección; no se puede fijar. Quitá la opción o declará el host en los destinos permitidos.» |
| Protocolos | `--proto`, `--proto-redir`, `--proto-default`, esquemas `ftp`, `ftps`, `file`, `gopher`, `dict`, `ldap`, `smb`, `sftp`, `scp`, `telnet`, `tftp`, `mqtt`, `imap`, `pop3`, `smtp`, `rtsp`, `ws`, `wss` | «Solo http y https.» |
| Autenticación fuera del esquema | `--oauth2-bearer` (se **acepta** y se convierte a `Authorization: Bearer ${SECRETO:...}`), `--digest`, `--ntlm`, `--negotiate`, `--anyauth`, `--aws-sigv4`, `--delegation`, `--krb`, `--sasl-authzid` | Para digest, NTLM y afines: «no soportado todavía; usá `-H "Authorization: ..."` con un secreto si el servicio lo permite». |
| Ejecución y enlaces con el sistema | `--engine`, `--ech`, `--ssl-sessions`, `--parallel`, `-Z`, `--parallel-max`, `--next`, `-:` | `--next` y `--parallel`: «escribí un pedido por línea y encadenalos con variables». |
| Shell | `$(...)`, backticks, `;`, `&&`, `\|\|`, `\|`, `>`, `>>`, `<`, `&`, `{}` de expansión de llaves, redirecciones `2>&1` | «El texto no se interpreta como shell; escribí el comando sin operadores. Para encadenar pedidos usá pasos.» |
| Variables de entorno | `$VAR`, `${VAR}`, `%VAR%` | «OMEGA no lee variables de entorno. Para un secreto usá `${SECRETO:nombre}`; para un valor común usá `${nombre}` y definilo en `variables`.» (`${nombre}` y `${SECRETO:nombre}` son los únicos `$` válidos.) |
| Otros shells | `^` de continuación (cmd), `` ` `` de continuación (PowerShell), `--%` | «Usá `\` para continuar la línea.» |
| TLS débil | `--tlsv1`, `--tlsv1.0`, `--tlsv1.1`, `--sslv2`, `--sslv3`, `--ciphers`, `--tls13-ciphers`, `--tls-max`, `--ssl-allow-beast`, `--ssl-revoke-best-effort`, `--insecure` sin activación, `--doh-insecure`, `--proxy-insecure` | «Se mantiene la configuración TLS segura del sistema.» |

### 4.5 Opciones desconocidas

Una opción que no está en ninguna de las listas anteriores se rechaza así: «Opción no reconocida: `--nombre`. OMEGA no puede saber qué efecto tiene, así que no la ejecuta. Si no afecta el resultado de la prueba, quitala del comando.»

Decisión: no se ignoran en silencio las desconocidas aunque parezcan inocuas. Una opción desconocida puede abrir una puerta (por ejemplo, una opción nueva de curl que lee un archivo). La lista de ignoradas de 4.3 es cerrada y se amplía a mano, con revisión, cuando aparece un caso real. Esto mantiene la flexibilidad en lo que importa (todo lo habitual) sin apostar la seguridad a lo desconocido.

### 4.6 Salida del analizador

```json
{
  "pedidos": [
    {"metodo": "POST", "url": "https://api.ejemplo.com/login",
     "cabeceras": [["Content-Type", "application/json"]],
     "cuerpo": {"tipo": "json", "texto": "{\"usuario\":\"ana\",\"clave\":\"${SECRETO:login_clave}\"}"},
     "auth_basica": null, "comprimido": false,
     "seguir_redirecciones": false, "max_redirecciones": 5,
     "tiempo_maximo_s": 10, "tiempo_conexion_s": 5, "tls_inseguro_pedido": false}
  ],
  "secretos_a_cargar": [{"nombre": "login_clave", "origen": "cuerpo JSON, campo clave"}],
  "advertencias": [{"opcion": "--http2", "mensaje": "Se ignora: OMEGA usa HTTP/1.1."}]
}
```

Reglas: los nombres de secreto se derivan del contexto (`auth_basic_clave`, `cabecera_authorization`, `cookie_sesion`, `campo_password`), con sufijo numérico si se repiten. El texto con el valor original se descarta apenas se arma la salida y no se loguea, ni siquiera en los errores del analizador (los mensajes citan opción y posición, no valores).

## 5. Formato JSON versionado de una prueba

Declarativo, sin código ni expresiones. `version` es un entero; la 1 es la inicial. Un cambio incompatible sube la versión y el modelo conserva el lector de las anteriores.

Claves de primer nivel:

| Clave | Tipo | Obligatorio | Descripción |
|---|---|---|---|
| `version` | entero | sí | Versión del formato. |
| `nombre` | texto 1 a 120 | sí | Nombre visible. |
| `descripcion` | texto hasta 1000 | no | Para qué sirve. |
| `hosts_permitidos` | lista de nombres | sí | Hosts a los que esta prueba puede conectarse (con puerto opcional). Se intersecta con la lista global (9.3). |
| `permitir_tls_inseguro` | booleano | no (falso) | Habilita `-k` (A8). |
| `variables` | objeto nombre a texto | no | Valores no secretos (`${nombre}`). |
| `pasos` | lista | sí | Entre 1 y el máximo de 8.1. |
| `severidad` | `critica`, `alta`, `media`, `baja`, `info` | no (`media`) | Severidad del hallazgo si falla. |

Cada paso:

| Clave | Descripción |
|---|---|
| `id` | Identificador único en la prueba (`[a-z][a-z0-9_]{0,31}`). |
| `curl` | El comando como lo pegó el admin, ya con secretos reemplazados por `${SECRETO:...}`. |
| `extraer` | Lista de extracciones (5.2). |
| `criterio` | Criterio de aceptación del paso (5.1). Si falta, el paso solo se ejecuta y extrae. |
| `continuar_si_falla` | `omitir` (por defecto), `continuar` o `abortar` (5.3). |
| `limpieza` | Booleano. Un paso de limpieza (logout) corre siempre al final aunque un paso anterior haya abortado. |

La API guarda el `curl` original ya tapado y el pedido normalizado se recalcula al ejecutar. Así hay una sola fuente de verdad y el analizador se puede mejorar sin migrar datos.

### 5.1 Catálogo de aserciones

Una aserción es un objeto con `tipo`, parámetros y una `descripcion` opcional (texto propio que se muestra en la evidencia y el hallazgo; si falta, se genera una).

| `tipo` | Parámetros | Se cumple si |
|---|---|---|
| `estado` | `igual` (número), `en` (lista), `entre` [min, max], `clase` (`1xx` a `5xx`, también lista) | El código HTTP coincide. |
| `cabecera_presente` / `cabecera_ausente` | `nombre` | La cabecera existe / no existe (nombre sin distinguir mayúsculas). |
| `cabecera_valor` | `nombre`, y uno de `igual`, `contiene`, `regex` | El valor cumple (por defecto sin distinguir mayúsculas en `igual` y `contiene`; `distinguir_mayusculas: true` lo cambia). |
| `cuerpo` | uno de `contiene`, `no_contiene`, `igual`, `regex` | El cuerpo (texto UTF-8, truncado al tope de 8.2) cumple. |
| `json` | `ruta` más uno de `igual`, `distinto`, `mayor`, `mayor_igual`, `menor`, `menor_igual`, `existe` (booleano), `es` (`cadena`, `numero`, `entero`, `booleano`, `nulo`, `objeto`, `lista`), `longitud` (entero o `{mayor, menor}`), `contiene`, `regex` | El valor en la ruta cumple. |
| `tiempo_maximo` | `ms` | La respuesta completa tardó menos o igual. |
| `tamano_maximo` | `bytes` | El cuerpo recibido pesa menos o igual (el tope duro de 8.2 sigue valiendo). |
| `redireccion` | `destino` (URL exacta) o `host`, y opcional `estado` | La respuesta es una redirección (sin seguirla) o la cadena seguida terminó en ese destino. |
| `todas` | `de` (lista de aserciones) | Todas se cumplen. |
| `alguna` | `de` | Al menos una se cumple. |
| `ninguna` | `de` | Ninguna se cumple. |

Negativas: toda aserción admite `"negar": true` (el equivalente expresivo de `cabecera_ausente`, `no_contiene` y similares para el resto). Anidado: los combinadores se anidan hasta **3 niveles** y 50 aserciones por criterio (el uso real no pasa de 2).

Rutas JSON (sin lenguaje de expresión): `$` raíz, `.clave`, `["clave con espacios"]`, `[0]`, `[-1]`, `[*]` (todos los elementos; la aserción vale si se cumple para todos, y con `cualquiera: true` si se cumple para alguno), y filtro simple `[?(@.clave == valor)]` con un solo operador de comparación (`==`, `!=`, `<`, `<=`, `>`, `>=`) entre una clave y un literal. No hay funciones, aritmética, scripts ni referencias entre elementos. Un tope de 1000 nodos visitados por ruta.

Regex acotadas: se usa `re` con las siguientes defensas: patrón de hasta 200 caracteres; rechazo de cuantificadores anidados (`(a+)+`, `(a*)*`, `(a|aa)+`) y de referencias hacia atrás; texto de entrada acotado a 64 KiB; y un tiempo límite de 200 ms (si vence, la aserción **falla** con el motivo «regex demasiado costosa», no cuelga la evaluación). Se descartó la ejecución en un hilo con `join(timeout)`: `re` no suelta el GIL, así que el hilo principal no recupera el control hasta que termina la búsqueda y el hilo no se puede matar. Implementación (FEAT-003): en el hilo principal, `signal.setitimer(ITIMER_REAL)` con un manejador que lanza una excepción (el motor de `re` revisa las señales mientras busca); fuera del hilo principal no hay forma de cortar la búsqueda, así que el tamaño del texto se acota según los cuantificadores ilimitados del patrón (64 KiB sin ninguno, 8 KiB con uno, 512 bytes con dos y 128 con tres) y si lo supera la aserción falla con «regex demasiado costosa para este tamaño de texto». Además se aceptan hasta 3 cuantificadores ilimitados (`*`, `+`, `{n,}`), se rechaza todo grupo repetido que contenga otro cuantificador o una alternativa (`(png|jpg)+` también) y las repeticiones `{n}` mayores a 1000. Esto es una defensa en capas, porque `re` de Python no tiene tiempo límite propio. Se registra como decisión a confirmar (12) si se prefiere un subconjunto propio de regex.

Valores de la aserción y variables: `${nombre}` se sustituye en los valores esperados (no en `regex` ni en `ruta`). `cuerpo` distingue mayúsculas por defecto y `cabecera_valor` no; ambos aceptan `distinguir_mayusculas` para cambiarlo. Un criterio inválido (clave desconocida, regex rechazada) lanza `ErrorCriterio` con las rutas de los errores antes de enviar nada.

Resultado de cada aserción: `{descripcion, cumplida, esperado, obtenido, motivo}` (y `hijos` en los combinadores). `esperado` y `obtenido` pasan por el enmascarado (7) y se truncan a 200 caracteres. Para los combinadores se informa cuáles hijos fallaron, así el mensaje dice **cuál** falló y no solo que el conjunto falló.

### 5.2 Extracciones y variables

Una extracción guarda un valor de la respuesta de un paso en una variable para los pasos siguientes.

| `desde` | Parámetros | Valor |
|---|---|---|
| `json` | `ruta` | Valor de la ruta JSON del cuerpo. |
| `regex` | `patron`, `grupo` (número o nombre, 1 por defecto), `sobre` (`cuerpo` por defecto, `cabeceras`, `url`) | El grupo de la primera coincidencia. Sin grupo en el patrón se usa la coincidencia completa. |
| `cabecera` | `nombre`, `regex` opcional con grupo | Valor de la cabecera (si hay varias, la última; con `todas: true` se unen con coma). |
| `cookie` | `nombre` | Valor de esa cookie en los `Set-Cookie` de la respuesta (solo el valor; atributos se ignoran). |

Cada extracción lleva `como` (nombre de la variable, `[a-z][a-z0-9_]{0,31}`) y `secreto` (booleano, **verdadero por defecto**: un valor extraído se trata como secreto, porque normalmente es un token o una sesión; el admin lo pone en `false` para valores como un id). Opcional `requerida` (verdadero por defecto): si no se encuentra el valor, el paso falla con ese motivo.

Variables: `${nombre}` se sustituye en URL, cabeceras y cuerpo del curl. `${SECRETO:nombre}` toma el valor del almacén de secretos. La sustitución es textual, de una sola pasada (el valor sustituido no se vuelve a interpretar, así que no hay inyección de variables) y ocurre **después** de analizar el curl: un valor con espacios, comillas o `;` no puede introducir opciones ni operadores. Variables con nombre no definido son un error de validación al guardar, no al ejecutar. Tamaño máximo por valor: 4 KiB; total de variables por ejecución: 64 KiB; 50 variables. En URL, el valor sustituido en el host no se admite (el host debe estar en `hosts_permitidos` desde el texto, nunca por variable), para que una variable extraída no redirija a un host nuevo.

### 5.3 `continuar_si_falla`

Define qué pasa con los pasos siguientes cuando el paso falla (aserción incumplida, error de red, extracción requerida ausente):

- `omitir` (**por defecto**): los pasos siguientes que dependan de este (que usan una variable que él extrae) se marcan «omitido» y no se ejecutan; los independientes se ejecutan igual.
- `continuar`: los pasos siguientes se ejecutan; los que usen una variable no extraída fallan por variable indefinida.
- `abortar`: no corre ningún paso más, salvo los de `limpieza` que no dependan de una variable que no existe.

Con `omitir`, lo que extrae un paso fallido se descarta aunque se haya encontrado (se sigue tapando por valor). Un paso `omitido` no ejecuta nada ni extrae, así que sus variables también cuentan como perdidas para los pasos siguientes. Superado el tiempo total de la prueba (120 s), los pasos que faltan quedan en `error`.

El estado final de la prueba es el peor de sus pasos: `cumplida`, `incumplida` (algún criterio falló), `error` (red, bloqueo de destino, límite) o `no_ejecutada`. Un paso omitido no cuenta como falla, pero se informa.

### 5.4 Ejemplo de varios pasos

```json
{
  "version": 1,
  "nombre": "Ciclo de sesión del portal",
  "descripcion": "Login, lectura del perfil y logout; el token no debe aceptarse después del logout.",
  "hosts_permitidos": ["api.ejemplo.com"],
  "permitir_tls_inseguro": false,
  "severidad": "alta",
  "variables": {"usuario": "ana@ejemplo.com"},
  "pasos": [
    {
      "id": "login",
      "curl": "curl -sS -X POST https://api.ejemplo.com/auth/login -H 'Content-Type: application/json' -d '{\"usuario\":\"${usuario}\",\"clave\":\"${SECRETO:login_clave}\"}'",
      "extraer": [
        {"desde": "json", "ruta": "$.data.token", "como": "token"},
        {"desde": "cookie", "nombre": "sid", "como": "sesion"},
        {"desde": "cabecera", "nombre": "X-Request-Id", "regex": "^req-([0-9a-f]+)$", "como": "peticion", "secreto": false},
        {"desde": "regex", "patron": "\"expira\":\\s*\"([^\"]+)\"", "como": "expira", "secreto": false}
      ],
      "criterio": {
        "tipo": "todas",
        "de": [
          {"tipo": "estado", "igual": 200, "descripcion": "El login responde 200"},
          {"tipo": "json", "ruta": "$.data.token", "es": "cadena", "descripcion": "Devuelve un token"},
          {"tipo": "cabecera_valor", "nombre": "Set-Cookie", "contiene": "HttpOnly", "descripcion": "La cookie de sesión es HttpOnly"},
          {"tipo": "tiempo_maximo", "ms": 2000}
        ]
      },
      "continuar_si_falla": "abortar"
    },
    {
      "id": "perfil",
      "curl": "curl -sS https://api.ejemplo.com/v1/perfil -H 'Authorization: Bearer ${token}' -b 'sid=${sesion}'",
      "criterio": {
        "tipo": "todas",
        "de": [
          {"tipo": "estado", "clase": "2xx"},
          {"tipo": "json", "ruta": "$.usuario.email", "igual": "${usuario}"},
          {"tipo": "cuerpo", "no_contiene": "password"},
          {"tipo": "cabecera_ausente", "nombre": "X-Powered-By", "descripcion": "No expone la tecnología"}
        ]
      }
    },
    {
      "id": "logout",
      "curl": "curl -sS -X POST https://api.ejemplo.com/auth/logout -H 'Authorization: Bearer ${token}'",
      "criterio": {"tipo": "estado", "en": [200, 204]},
      "limpieza": true
    },
    {
      "id": "token_revocado",
      "curl": "curl -sS https://api.ejemplo.com/v1/perfil -H 'Authorization: Bearer ${token}'",
      "criterio": {"tipo": "estado", "en": [401, 403], "descripcion": "El token revocado ya no sirve"}
    }
  ]
}
```

En la aserción `json`, el parámetro `tipo` de la tabla 5.1 (tipo de dato del valor) se escribe `es`, porque `tipo` ya nombra la aserción: `{"tipo": "json", "ruta": "$.data.token", "es": "cadena"}`. La validación rechaza claves desconocidas con mensaje.

Si el login falla con `abortar`, `perfil` y `token_revocado` quedan omitidos. El logout (limpieza) corre igual solo si no depende de algo que el paso fallido debía extraer; como usa `${token}`, que no existe, también queda omitido (un paso de limpieza sin sus variables no puede enviar nada útil).

### 5.5 Validación al guardar

El modelo rechaza, con mensaje que ubica la ruta del error (`pasos[1].criterio.de[2].regex`): claves desconocidas (evita errores de tipeo que silencian un control), versiones no soportadas, ids repetidos, variables usadas y no definidas, secretos referenciados que no existen en el almacén (advertencia, no error: se pueden cargar después), hosts fuera de la lista global, y todos los límites de la sección 8.

## 6. Cliente seguro

`cliente.py` ejecuta un pedido normalizado. Nunca invoca `subprocess`, `os.system` ni `curl`. Se apoya en `destinos.py`:

1. Valida esquema (`http` o `https`) y que el host esté en `hosts_permitidos` de la prueba **y** en la lista global (A3).
2. Resuelve con `resolver_seguro` y conecta contra la IP validada (A2). El nombre original se usa para SNI y para verificar el certificado.
3. Cada redirección repite 1 y 2. El método se ajusta como curl (301, 302 y 303 pasan a GET salvo 307 y 308) y si cambia el host o el puerto **no** se reenvían `Authorization`, `Cookie`, ninguna cabecera con nombre sensible (la misma regla de 7.1: `X-Api-Key`, `X-Auth-Token` y cualquiera que contenga `token`, `secret`, `key`, `password` o `auth`) ni la `Host` propia (8.4). Los dos hosts pueden estar declarados y no merecer la misma confianza. El query de la URL de destino no se toca: lo arma el servidor en `Location`, no la prueba; si el servidor copia ahí un secreto, ya lo tiene.
4. Lee la respuesta con tope de bytes y de tiempo (8.2). Descomprime con tope.
5. Devuelve estado, cabeceras, cuerpo truncado, cadena de redirecciones, tiempos y un indicador de truncado.

### 6.1 Admitir http solo a hosts declarados

Hoy `destinos.py` rechaza http (`_SoloHTTPS`) y `validar_url` exige https. Nota: aunque el cliente admita http a hosts declarados, el gate OPA lo rechaza antes (D2). Cambio previsto, sin alterar a los demás consumidores (DefectDojo, GitHub, GitLab e inteligencia siguen solo con https):

- `opener(..., http_permitido=frozenset())`: parámetro nuevo, por defecto vacío, que conserva el comportamiento actual.
- Si `http_permitido` no está vacío, se instala un `ManejadorHTTPSeguro` (con `ConexionSeguraHTTP`, subclase de `http.client.HTTPConnection` que usa el mismo `_conectar` validado) en lugar de `_SoloHTTPS`, y rechaza cualquier host que no esté en el conjunto, incluso en redirecciones (de https a http y de http a http).
- `validar_url(url, http_permitido=frozenset())` acepta `http` solo si el host está en el conjunto.
- Un host declarado para http se anota en la evidencia con el aviso «conexión sin cifrar» (visible igual que el de TLS inseguro).
- La resolución a IP interna sigue exigiendo `OMEGA_DESTINOS_INTERNOS`: declarar un host para http **no** lo habilita si resuelve a una IP interna (son dos declaraciones distintas, ambas explícitas). La metadata sigue prohibida siempre.

Los tests de destinos existentes deben seguir en verde sin cambios; se agregan tests para el camino http (permitido, host no declarado, redirección https a http no declarada, IP interna sin declarar).

Implementación (FEAT-002): `cliente.py` abre sus conexiones con `ConexionSegura` y `ConexionSeguraHTTP` de `destinos.py` y sigue las redirecciones a mano, para revalidar el host declarado en cada salto y recortar el cuerpo y el tiempo. El extra `opener(http_permitido=...)` queda disponible para otros consumidores. Un host declarado en la prueba se acepta para http y https; el aviso «Conexión sin cifrar (http)» sale en `Respuesta.advertencias`. Los valores `${...}` los resuelve quien llama con el parámetro `sustituir` (la etapa de variables); si queda alguno sin resolver, el cliente falla sin enviar nada. `-u` y `--oauth2-bearer` se normalizan a `auth_basica` y a una cabecera `Authorization: Bearer ${SECRETO:...}`.

### 6.2 TLS inseguro

Con `permitir_tls_inseguro` y `-k` en el paso, se construye un `ssl.SSLContext` sin verificación de certificado ni de nombre solo para ese paso. La evidencia lleva la advertencia «Verificación de certificado desactivada» y se registra un evento de auditoría por ejecución. Sin ambas condiciones, el contexto es el de `ssl.create_default_context()`.

## 7. Enmascarado de secretos

### 7.1 Qué se reutiliza y qué se extiende

Se reutiliza `omega/web/informe/estructura.py`: `tapar`, `valores_secretos`, `es_secreto`, `lineas_secretas`, `tapar_valores` y los fragmentos que ya se usan para los secretos en los informes. `enmascarado.py` los envuelve y suma:

- Cabeceras: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, `X-Csrf-Token`, `X-Amz-Security-Token`, y cualquier cabecera cuyo nombre contenga `token`, `secret`, `key`, `password` o `auth`. El valor se tapa completo (se conserva el esquema: `Bearer ********`, y en `Set-Cookie` el nombre de la cookie y los atributos).
- Cuerpos JSON: las claves `password`, `passwd`, `clave`, `contrasena`, `token`, `access_token`, `refresh_token`, `id_token`, `secret`, `client_secret`, `apikey`, `api_key`, `authorization`, en cualquier nivel.
- Cuerpos de formulario (`a=b&c=d`): las mismas claves.
- Query string de la URL: los mismos nombres de parámetro.
- Por valor (desde 3 caracteres: un secreto más corto taparía texto común; el almacén de la etapa 2 debe exigir ese mínimo; también se tapan sus formas en porcentaje, escapada en JSON y en base64): todo valor secreto conocido de la ejecución (secretos de `${SECRETO:...}` y valores extraídos con `secreto: true`) se busca y se tapa en cualquier texto de salida (URL, cabeceras, cuerpo, mensajes de error, esperado y obtenido de las aserciones), incluso si la clave no es reconocible.

### 7.2 Decisión: tapado total, sin prefijo

`tapar` de `estructura.py` conserva los 4 primeros caracteres. Para secretos de curl se decide **no** conservar ninguno (`********`), porque la evidencia sale del objeto (informe, PDF, hallazgo) y los 4 primeros caracteres de un token facilitan correlacionar y reducen la entropía de secretos cortos. La función de enmascarado de curls tapa completo; el resto de `estructura.py` no cambia.

Lo que no se puede tapar por clave ni por valor conocido (un secreto que aparece en un cuerpo HTML sin estructura) se cubre con `tapar(linea, todo=True)` sobre las líneas del cuerpo de la evidencia como segunda barrera, aceptando falsos positivos (más tapado antes que una filtración).

Costo acotado (revisión de FEAT-003): el texto que se enmascara viene del servidor probado, así que las regex tienen que ser lineales. `clave = valor` (en `enmascarado.py` y `_CLAVE_SECRETA` de `estructura.py`) arranca en la palabra clave en lugar de un prefijo `[\w.\-]*`, que con `"a." * 8000` costaba unos 10 s; el sufijo de la clave se acota a 128 caracteres (una clave con más de 128 caracteres después de la última palabra clave no se reconoce por nombre, pero sigue la barrera por valor conocido). La contraseña en URL (`esquema://usuario:clave@`) busca el esquema solo desde el comienzo de cada tramo de caracteres de esquema. Cada valor de cabecera de la evidencia se recorta a 4 KiB (con «…») después de tapar los valores conocidos y antes de las regex. La captura enmascara cada línea una sola vez; sigue pasando el texto por `Enmascarador.texto` como última barrera, porque puede recibir un resultado que no salió de `evidencia`. Hay tests adversariales con tope de 1 s de CPU (`tests/test_curls_enmascarado.py`, `TextoAdversarialTest`).

### 7.3 Dónde se aplica

Se tapa en el orden: antes de guardar el curl (analizador, 4.6), antes de loguear o devolver un error, antes de armar la evidencia, antes de generar el SVG y antes de armar el hallazgo. Un test recorre todas las salidas de una ejecución con secretos conocidos y falla si el valor aparece en alguna.

## 8. Límites

### 8.1 Cantidades

| Límite | Valor inicial | Configurable (etapa 2) |
|---|---|---|
| Pruebas por objeto | 20 | `OMEGA_CURLS_MAX_PRUEBAS` |
| Pasos por prueba | 10 | `OMEGA_CURLS_MAX_PASOS` |
| Comandos curl por texto pegado | 10 | no |
| Extracciones por paso | 10 | no |
| Aserciones por criterio | 50 (anidado hasta 3 niveles) | no |
| Variables por prueba | 50 | no |
| Hosts permitidos por prueba | 20 | no |
| Saltos de redirección | 5 por defecto, 10 máximo | no |
| Ejecuciones simultáneas de pruebas | 2 por evaluación | `OMEGA_CURLS_CONCURRENCIA` |

### 8.2 Tamaños y tiempos

| Límite | Valor inicial |
|---|---|
| Texto del comando curl | 16 KiB |
| Cabeceras enviadas | 64, 8 KiB en total |
| Cuerpo enviado | 256 KiB |
| Valor de variable | 4 KiB; 64 KiB en total |
| Cuerpo recibido que se lee | 1 MiB (el resto se descarta y se marca «truncado») |
| Cabeceras recibidas | 64 KiB |
| Cuerpo descomprimido | 1 MiB (misma regla, protege de bombas) |
| Evidencia: cuerpo en la imagen | 40 líneas de 120 caracteres |
| Evidencia: cabeceras en la imagen | 30 líneas |
| Tiempo de conexión | 5 s por defecto, 10 s máximo |
| Tiempo por paso | 10 s por defecto y máximo (especificación v1 §6) |
| Tiempo total de la prueba | 120 s |
| Regex: patrón / entrada / ejecución | 200 car. / 64 KiB / 200 ms |

### 8.3 Cabeceras prohibidas al enviar

`Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `Expect`, `TE`, `Trailer`, `Proxy-*`. El cliente las fija y evita el contrabando de pedidos (request smuggling). Un valor de cabecera con `\r` o `\n` (inyección de cabecera) se rechaza.

### 8.4 Cabecera `Host` propia

Se admite `-H "Host: nombre"` o `-H "Host: nombre:puerto"` para probar virtual hosts o un backend por IP (decisión del usuario: maleabilidad). Condiciones:

- El valor tiene que estar en `hosts_permitidos` de la prueba (y en la lista global si se informa). Sin puerto se toma el del esquema (80 o 443), así que `nombre` sin puerto en la lista lo admite con cualquier puerto y `nombre:puerto` solo con ese. `validar_prueba` lo informa al guardar y el cliente lo vuelve a comprobar en cada salto.
- Va una sola vez, sin variables (`${...}`), y con forma de nombre de host o IP entre corchetes.
- No cambia a dónde se conecta OMEGA: la conexión, la resolución DNS validada, el SNI y la verificación del certificado siguen saliendo del host de la URL. Para https contra una IP con un certificado de otro nombre hace falta `-k` y `permitir_tls_inseguro`, como en curl.
- Si una redirección cambia de host o de puerto, la `Host` propia se descarta (6, punto 3).
- El analizador agrega un aviso que recuerda declararlo.

## 9. API (etapa 2)

### 9.1 Permisos

Se reutilizan los permisos existentes, sin permisos nuevos: `leer` para leer (hoy los GET de evaluaciones), `evaluar` para ejecutar y `ajustes` para crear, editar o borrar pruebas y secretos (los mismos que usan las rutas de ajustes). La decisión final de permiso por ruta va en 12. Todas las rutas siguen el patrón de `omega/api.py`: `Ruta(metodo, regex, permiso, handler, descripcion)`, CSRF con `X-OMEGA-CSRF` en las mutaciones y auditoría con `data`.

### 9.2 Rutas previstas

El objeto evaluado es el contexto de la evaluación (institución, producto, componente, repositorio) que ya usa OMEGA. Las pruebas cuelgan del identificador que el modelo de datos defina en la etapa 2 (`{objeto}` abajo).

| Método y ruta | Permiso | Entrada | Salida | Descripción |
|---|---|---|---|---|
| `POST /api/curls/analizar` | `ajustes` | `AnalizarCurlEntrada` | `AnalizarCurlSalida` | Analiza un texto pegado sin guardar ni ejecutar: devuelve pedidos normalizados tapados, advertencias y secretos a cargar, o el error con qué cambiar. |
| `GET /api/objetos/{objeto}/curls` | `leer` | | `PruebaCurlLista` | Lista las pruebas del objeto (sin secretos). |
| `POST /api/objetos/{objeto}/curls` | `ajustes` | `PruebaCurlEntrada` | `PruebaCurl` | Crea una prueba. |
| `GET /api/objetos/{objeto}/curls/{prueba}` | `leer` | | `PruebaCurl` | Lee una prueba. |
| `POST /api/objetos/{objeto}/curls/{prueba}` | `ajustes` | `PruebaCurlEntrada` | `PruebaCurl` | Reemplaza una prueba (revisión nueva; las anteriores quedan para auditar). |
| `DELETE /api/objetos/{objeto}/curls/{prueba}` | `ajustes` | | `Confirmacion` | Borra (baja lógica). |
| `POST /api/objetos/{objeto}/curls/{prueba}/ejecutar` | `evaluar` | `EjecutarCurlEntrada` | `ResultadoCurl` | Ejecución en seco (fuera de una evaluación) para ver el resultado y la captura. Con límites de frecuencia. |
| `GET /api/evaluations/{evaluacion}/curls` | `leer` | | `ResultadoCurlLista` | Resultados de las pruebas de una evaluación (etapa 3). |
| `GET /api/evaluations/{evaluacion}/curls/{prueba}/captura.svg` | `leer` | | SVG | Captura de evidencia (etapa 4; ver 10.4 sobre `reply`). |
| `GET /api/curls/secretos` | `ajustes` | | `SecretoCurlLista` | Nombres, estado cargado o no y fecha. Nunca el valor. |
| `POST /api/curls/secretos/{nombre}` | `ajustes` | `SecretoCurlEntrada` | `SecretoCurl` | Carga o rota un secreto. |
| `DELETE /api/curls/secretos/{nombre}` | `ajustes` | | `Confirmacion` | Borra un secreto. |
| `GET /api/curls/ajustes` | `ajustes` | | `AjustesCurls` | Hosts permitidos globales y límites vigentes. |
| `POST /api/curls/ajustes` | `ajustes` | `AjustesCurls` | `AjustesCurls` | Cambia los hosts permitidos globales. Los hosts que no estaban ya tienen que repetirse en `confirmar_hosts_nuevos`; si no coinciden, 400. |

Los nombres de ruta definitivos se ajustan a la convención que tenga `omega/api.py` en ese momento. Los esquemas usan los helpers de `omega/esquemas_api.py` (`cadena`, etc.) y toda propiedad hoja lleva `x-omega-datos` del vocabulario cerrado `DATOS`. Al agregar rutas se regeneran `docs/api/openapi.json` (`python3 -m omega.openapi especificacion`) y `docs/seguridad/inventario-datos-api.md` (`python3 -m omega.openapi inventario`); los tests existentes fallan si se desvían.

### 9.3 Esquemas previstos y clasificación `x-omega-datos`

No hace falta una clase nueva en el vocabulario: las clases actuales alcanzan. La decisión de si el contenido de una prueba (que puede revelar rutas internas de una API) debe ser `configuracion` o `codigo-fuente` va en 12; se propone `configuracion`.

**AnalizarCurlEntrada**

| Campo | Tipo | Oblig. | `x-omega-datos` |
|---|---|---|---|
| `texto` | cadena (máx. 16 KiB) | sí | `credencial` (puede traer secretos pegados: se trata como la clase más sensible) |
| `permitir_tls_inseguro` | booleano | no | `configuracion` |

**AnalizarCurlSalida** (todo ya tapado)

| Campo | Tipo | `x-omega-datos` |
|---|---|---|
| `pedidos[].metodo`, `pedidos[].url` | cadena | `configuracion` |
| `pedidos[].cabeceras[]` | lista de pares tapados | `configuracion` |
| `pedidos[].cuerpo` | objeto (`tipo`, `texto` tapado) | `configuracion` |
| `secretos_a_cargar[].nombre`, `.origen` | cadena | `operativo` |
| `advertencias[].opcion`, `.mensaje` | cadena | `operativo` |
| `error.mensaje`, `error.opcion`, `error.posicion` | cadena, entero | `operativo` |

**PruebaCurlEntrada** y **PruebaCurl**

| Campo | Tipo | Oblig. | `x-omega-datos` |
|---|---|---|---|
| `version` | entero | sí | `configuracion` |
| `nombre`, `descripcion` | cadena | sí, no | `configuracion` |
| `hosts_permitidos[]` | cadena | sí | `configuracion` |
| `permitir_tls_inseguro` | booleano | no | `configuracion` |
| `severidad` | cadena (enumerada) | no | `operativo` |
| `variables` | objeto de cadenas | no | `configuracion` |
| `pasos[].id` | cadena | sí | `operativo` |
| `pasos[].curl` | cadena, ya con `${SECRETO:...}` | sí | `configuracion` en la salida; `credencial` en la entrada (el cliente puede pegar secretos que el servidor reemplaza) |
| `pasos[].extraer[]`, `pasos[].criterio`, `pasos[].continuar_si_falla`, `pasos[].limpieza` | objetos | no | `configuracion` |
| `id`, `objeto`, `revision`, `creada`, `creada_por` | cadena y enteros | solo salida | `operativo`; `creada_por` es `personal` |

**EjecutarCurlEntrada**: `evaluacion` (cadena, opcional) `operativo`; `guardar_resultado` (booleano) `operativo`.

**ResultadoCurl**

| Campo | Tipo | `x-omega-datos` |
|---|---|---|
| `estado` (`cumplida`, `incumplida`, `error`, `no_ejecutada`) | cadena | `operativo` |
| `pasos[].id`, `.estado`, `.duracion_ms`, `.http_estado` | cadena y enteros | `operativo` |
| `pasos[].aserciones[]` (`descripcion`, `cumplida`, `esperado`, `obtenido`, `motivo`) | objetos tapados | `hallazgo` |
| `pasos[].evidencia` (cabeceras y cuerpo truncados y tapados, cadena de redirecciones) | objeto | `hallazgo` |
| `advertencias[]` | cadena | `operativo` |
| `captura_hash` (SHA-256 del SVG) | cadena | `operativo` |

**SecretoCurlEntrada**: `valor` (cadena, 1 a 4 KiB) `credencial`. **SecretoCurl** y su lista: `nombre` `operativo`, `cargado` booleano `operativo`, `actualizado` `operativo`, `actualizado_por` `personal`. El valor nunca sale en ninguna respuesta.

**AjustesCurls**: `hosts_permitidos[]` `configuracion`, `limites` (objeto de enteros) `configuracion`.

Errores: `{"error": "mensaje"}` como el resto de la API, con el mensaje de 4.4 o 4.5 y la ruta del error de 5.5. El inventario de datos agregará las rutas nuevas en «Credenciales: endpoints donde viajan» (las de entrada con `texto`, `valor` y `pasos[].curl`).

### 9.4 Almacenamiento de secretos

Los valores de `${SECRETO:nombre}` no pueden ir en la base en claro. Opciones evaluadas:

| Opción | Pros | Contras |
|---|---|---|
| A. Secrets de Kubernetes con el mecanismo de `omega/secretos.py` | Ya existe; RBAC acotado; sin valor en la base | Solo nombres fijos en `omega-system`: hay que ampliar el RBAC y la ValidatingAdmissionPolicy para nombres dinámicos; en Docker local son archivos 0600 |
| B. Cifrado en la base con clave maestra del despliegue | Nombres dinámicos, sin cambios de RBAC | Hay que manejar la clave maestra (rotación, pérdida); implementación criptográfica propia en stdlib (sin AES en `hashlib`/`hmac`) |
| C. Un único Secret por «paquete de secretos de curls» (JSON) | Un solo nombre fijo | Un secreto filtrado expone todos; cambio de uno reescribe el resto |

Propuesta: **A con un único nombre nuevo `omega-curls`** (clave por secreto dentro del mismo Secret, con claves `[-._a-zA-Z0-9]`), porque reutiliza el mecanismo auditado de `secretos.py` y no obliga a escribir criptografía en stdlib. El costo es sumar `omega-curls` a `NOMBRES`, al RBAC y a la política. Esto cambia manifiestos, pero **solo si la función se usa** (sin pruebas el Secret no se crea). **Resuelto de otra forma:** se usó la bóveda existente (ver «Estado real», D3).

## 10. Imagen de evidencia (etapa 4)

### 10.1 Qué se genera

Un SVG por paso con evidencia (o uno por prueba con los pasos apilados), generado por OMEGA, que muestra: encabezado (nombre de la prueba, paso, método y URL tapada), línea de estado y tiempos, cabeceras principales tapadas, cuerpo truncado y tapado, las aserciones con marca de cumplida o incumplida y esperado contra obtenido, y las advertencias (TLS inseguro, http sin cifrar, opciones ignoradas). Es el equivalente a la «foto» que hoy se muestra para un secreto.

### 10.2 Auto-contenido y determinista

- Solo `<svg>`, `<rect>`, `<text>`, `<tspan>` y `<line>`; sin `<script>`, `<foreignObject>`, `<image>`, `<a>`, `<use>` externos, `<style>` con `@import` ni `href`. Estilos como atributos (`fill`, `font-family="monospace"`).
- Fuente `monospace` genérica y ancho de carácter fijo calculado (`0.6 * tamaño`), igual que `pdf.py` estima el ancho: sin medir fuentes, sin `textLength`.
- Texto envuelto a ancho fijo (120 columnas) y truncado (8.2) con marca `…[truncado]`.
- Escape de **todo** texto de la respuesta y del curl con `xml.sax.saxutils.escape` (`&`, `<`, `>`) y de atributos con comillas; los caracteres de control salvo `\n` se reemplazan por `·`; los caracteres fuera del plano básico se conservan escapados como referencias numéricas para que no dependan de la codificación.
- Sin fechas, sin identificadores aleatorios, sin orden de diccionario sin fijar: la misma ejecución produce los mismos bytes. La hora de la ejecución viaja en el resultado, no dentro del dibujo, o va en un texto fijado por parámetro. Esto permite tests de «golden file» y un `captura_hash` estable.
- Dimensiones fijas por cantidad de líneas; colores de estado en un conjunto cerrado (verde, rojo, ámbar).

### 10.3 En el informe HTML

Hay dos informes. El informe completo (`omega/web/informe/informe_completo.py`) tiene `CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:"`, que admite `<img src="data:image/svg+xml;base64,...">`. La página `omega/web/report.py` usa `POLICY` con `default-src 'none'` y hashes de estilo y script, **sin** `img-src`: ahí una imagen `data:` se bloquea.

Decisión: incrustar el SVG **en línea** (`<svg>...</svg>` dentro del HTML), no como `<img>`. Un SVG en línea no es una carga de recurso, así que `default-src 'none'` no lo bloquea y no hace falta tocar ninguna CSP ni agregar `img-src`. Es la misma técnica que ya usa `vistas.py` para los íconos (`<svg ... aria-hidden="true">`) y `web_diagramas.py` para los diagramas. Las reglas de estilo del SVG van como atributos, así que `REPORT_STYLE_HASH`, `FILTER_HASH` y el hash de `report.STYLE` **no cambian** (están calculados sobre `REPORT_STYLE`, `FILTER_SCRIPT` y `STYLE`; si se agregara CSS nuevo a esas constantes habría que recalcular y los tests de CSP lo detectarían). Para accesibilidad: `role="img"` y `<title>` con el resumen de texto plano (escapado).

Esto exige que el SVG sea XSS-seguro (10.2) porque queda dentro del documento. La alternativa `<img src="data:image/svg+xml;base64,...">` aísla mejor (un SVG en `<img>` no ejecuta scripts ni carga recursos aun si hubiera un error de escape), pero requiere `img-src data:` en `report.POLICY` y recalcular los hashes. Queda como D5 (se propone en línea con los controles de 10.2 más un test que busca cualquier etiqueta o atributo fuera de la lista blanca en la salida).

### 10.4 Descarga del SVG por la API

`reply_file` envía con `CSP_ARCHIVO = "default-src 'none'; frame-ancestors 'none'; sandbox"` y `reply` con la CSP general; ambas llevan `X-Content-Type-Options: nosniff`. Para `captura.svg` se usa `reply(200, svg, "image/svg+xml; charset=utf-8", {"Content-Security-Policy": CSP_ARCHIVO})`, que con `sandbox` y `default-src 'none'` impide scripts aunque abran el SVG directo en el navegador. `Content-Disposition: attachment` es opcional.

### 10.5 En el PDF: lo que se logra y lo que no

Seamos claros: `omega/pdf.py` es un generador mínimo que escribe texto con las fuentes base (Helvetica y Courier), sin imágenes, sin gráficos vectoriales y sin dependencias; `build(blocks, footer)` solo recibe pares `(estilo, texto)`. **El PDF hoy no puede mostrar una imagen ni un SVG.** Opciones:

1. **Equivalente textual (se propone para la etapa 4).** Agregar al PDF un bloque `mono` con la misma evidencia en texto: estado, cabeceras y cuerpo truncados y tapados, y las aserciones con `[CUMPLE]` o `[FALLA]`, esperado contra obtenido. Usa `STYLES["mono"]` (Courier 8) ya existente, no cambia el generador y reaprovecha el enmascarado. Es honesto: el PDF lleva la evidencia, no la imagen.
2. **Rectángulos y líneas vectoriales en el PDF.** Extender `pdf.py` con operadores de dibujo (`re`, `f`, `S`, `rg`) para reproducir la caja de la captura y el texto en Courier. Es posible porque el contenido de la página es un flujo de operadores, y mantiene el PDF auto-contenido y determinista, pero es un cambio del generador (límites de página, saltos, tests) y es una aproximación, no la misma imagen.
3. **Incrustar una imagen rasterizada (PNG/JPEG).** Requiere rasterizar el SVG (sin dependencias no hay motor de texto ni de render en stdlib; habría que dibujar a mano un mapa de bits con una fuente propia). Se descarta por costo y fragilidad.

Propuesta: etapa 4 entrega HTML con SVG en línea y PDF con el equivalente textual (opción 1). La opción 2 queda como mejora posterior si el usuario quiere el recuadro en el PDF.

## 11. Integración con la evaluación (etapa 3)

- Las pruebas del objeto se ejecutan como una fase más de la evaluación, después de los análisis estáticos. **Implementado:** corren en el Core a pedido del Worker (`POST /internal/curls/{eid}`), no en el Worker ni en el pod de escaneo. La política de red está en [curls-evaluacion-red.md](curls-evaluacion-red.md); con la función sin uso no cambia nada.
- Hallazgo: una prueba `incumplida` genera un hallazgo con regla `curl-prueba`, severidad de la prueba, título «Prueba “nombre” no cumple: descripción de la primera aserción fallida» y la captura asociada. Una prueba en `error` genera un hallazgo informativo («no se pudo ejecutar: motivo») para no confundir un fallo de la red con un incumplimiento. Una prueba cumplida no genera hallazgo, pero queda en el informe como evidencia de control aprobado.
- Los hallazgos de curl se deduplican por (prueba, paso, huella de la aserción); el de un error, por prueba y llevan el `captura_hash` para detectar cambios.
- El tipo del hallazgo no es `secreto`: `es_secreto` no aplica y no se tapan por esa vía; se tapan por `enmascarado.py`.
- Cobertura: una prueba no ejecutada por límite o por bloqueo de destino se informa en «Motores sin evidencia» y no se esconde.

## 12. Decisiones tomadas y a confirmar con el usuario

Tomadas (se pueden cambiar, pero son las del diseño):

1. Cliente propio sobre `destinos.py`; nunca binario curl ni shell.
2. Hosts permitidos explícitos, por prueba y globales (se intersectan); sin variables en el host.
3. Verificación TLS por defecto; `-k` solo con `permitir_tls_inseguro` por prueba, con aviso y auditoría.
4. Opciones desconocidas se rechazan; la lista de inocuas ignoradas es cerrada (4.3).
5. Un comando por línea; los operadores de shell se rechazan; `--next` y `--parallel` también.
6. Tapado completo (sin 4 primeros caracteres) en evidencia de curls.
7. Todo valor extraído es secreto salvo `"secreto": false`.
8. `continuar_si_falla` por defecto `omitir`.
9. Regex acotadas con defensas en capas, no un motor propio.
10. Control compensatorio de los hosts globales: agregar un host abre la red de todas las pruebas, así que `POST /api/curls/ajustes` exige `confirmar_hosts_nuevos` con exactamente los hosts agregados (la UI los muestra y pide confirmar) y deja dos registros con `auth.audit`: `curls.hosts` (lista completa) y `curls.hosts.agregados` (solo los nuevos). No se agregan eventos al SIEM.
11. `${SECRETO:alias}` solo resuelve alias de la bóveda con `kind` `header_token`, `api_key`, `basic_auth` o `generic` y `source_match` `curl` o `*`; cualquier otro se trata como faltante.
12. El tapado de cuerpos que no son JSON ni formulario corre primero sobre el texto completo (secretos con saltos de línea) y cubre las formas porcentaje, JSON, base64, hexadecimal y entidades HTML decimales y hexadecimales.
13. SVG en línea en el HTML; PDF con equivalente textual.
14. Sin reintentos automáticos (se ignoran `--retry*`).
15. Formato JSON declarativo con rechazo de claves desconocidas y versión entera.

A confirmar:

| # | Pregunta | Propuesta |
|---|---|---|
| D1 | ¿Quién gestiona hosts permitidos globales: solo el admin con permiso `ajustes`, o también un operador por variable de entorno (`OMEGA_CURLS_HOSTS`)? | `ajustes` en pantalla y un tope por entorno que el admin no pueda superar. |
| D2 | ¿Se acepta http plano (sin cifrar) a hosts declarados, o solo https? | Se propuso aceptarlo con aviso visible. Resolución vigente: no se acepta; el gate OPA exige https (no relajar controles). |
| D3 | Almacén de secretos: Secret de Kubernetes `omega-curls` (A), cifrado en base (B) u otro. | A (9.4). |
| D4 | ¿Una prueba puede apuntar a hosts internos? | Sí, solo si además están en `OMEGA_DESTINOS_INTERNOS` y resuelven a RFC1918; si no, se rechazan. Loopback y metadata nunca. |
| D5 | ¿La imagen va en línea o como `<img data:>`? | En línea (10.3). |
| D6 | ¿Alcanza el equivalente textual en el PDF o se quiere el recuadro vectorial? | Textual primero (10.5). |
| D7 | ¿Qué severidad tiene por defecto un hallazgo de curl y quién puede cambiarla? | `media`, editable por prueba. |
| D8 | ¿Ejecutar curls en cada evaluación, o solo cuando el admin lo pide o en las programadas? | En cada evaluación del objeto que tenga pruebas habilitadas, con un interruptor por prueba (propuesta original; **no implementado**: hoy corren todas las vigentes, ver D8 arriba). |
| D9 | ¿Permisos: reutilizar `leer`, `evaluar` y `ajustes` o crear uno propio (`curls`)? | Reutilizar. |
| D10 | ¿Se guardan los cuerpos de respuesta completos? | No: solo el truncado y tapado de la evidencia. |
| D11 | ¿Digest, NTLM y otras autenticaciones se soportan alguna vez? | No en esta versión. |
| D12 | ¿Reemplazar la regex de `re` por un subconjunto propio que garantice tiempo lineal? | No ahora; revisar si aparece un caso de abuso. |
| D13 | Retención de resultados y capturas. | La de las evaluaciones, sin retención propia. |
| D14 | ¿El `-k` se puede activar globalmente o solo por prueba? | Solo por prueba. |

## 13. Verificación prevista por etapa

- Etapa 1: tests unitarios del analizador (positivos de cada opción de 4.2, pegados de 4.1, un rechazo por cada fila de 4.4 y 4.5), de criterios y extracciones, del enmascarado (ningún valor secreto en ninguna salida), de la captura (escape de `<script>`, `&`, comillas; salida determinista) y del cliente contra un servidor `http.server` local con `127.0.0.1` declarado en `OMEGA_DESTINOS_INTERNOS`; además tests negativos de seguridad (host no declarado, IP interna, metadata, redirección a host no permitido, esquema `file://`, límite de tamaño y de tiempo). Se corre `python3 -m unittest discover -s tests -p 'test_*.py'`, `python3 -m compileall -q omega`, `python3 -m omega.engines` y `python3 ops/omega/check-action-runtimes.py`.
- Etapa 2: tests de rutas, de permisos, de CSRF, del esquema (la suite que compara `docs/api/openapi.json` y el inventario).
- Etapas 3 y 4: tests de integración de la evaluación y del informe (CSP y hashes sin cambios, SVG sin etiquetas fuera de la lista blanca).
- Con la función sin uso, un test verifica que no se abre ninguna conexión y que el resultado de la evaluación es el mismo que antes.
