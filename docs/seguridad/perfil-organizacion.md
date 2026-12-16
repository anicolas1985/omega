# Perfil de la organización y modo de taint ruidoso

Dos extensiones opcionales del control SAST de Semgrep. Las dos están apagadas por defecto y usan solo Semgrep Community Edition. Con ninguna activada, el comando de Semgrep es idéntico al de siempre.

## Perfil `reglas_org.yml`

Permite que el equipo declare sus propios envoltorios, fuentes y sanitizadores. Ejemplo: `Entrada.leer(...)` es una fuente, `Limpiar.sql(...)` sanea y `Db.ejecutar(...)` es un sumidero. Hay un ejemplo completo en `tests/fixtures_org/reglas_org.yml`.

### Dónde vive y cómo llega al motor

1. **Vive en la configuración de OMEGA, nunca en el repositorio escaneado.** Un repositorio no confiable podría declarar sanitizadores falsos para esconder sus propios hallazgos. El administrador monta el archivo en el Core y el Worker (por ejemplo desde un ConfigMap) y apunta a él con `OMEGA_REGLAS_ORG=/etc/omega/reglas_org.yml`. Sin la variable no hay perfil.
2. `prepare` (`omega/transfer.py`) valida el archivo con `omega/perfil_org.py` y escribe siempre `/salida/reglas_org.yml`, igual que hace con `reglas_datos.yaml`. Si el perfil falta o es inválido, escribe un archivo sin reglas (`{"rules": []}`).
3. `scan_command` (`omega/engines.py`) agrega `--config /salida/reglas_org.yml` al comando de Semgrep cuando `OMEGA_REGLAS_ORG` está definida y el control SAST está seleccionado. Inserta el `--config` antes de los existentes, así que el cálculo por índice de `data-rules` no cambia. Como el archivo existe siempre (con reglas o vacío), Semgrep no falla por un `--config` ausente.
4. Los hallazgos salen en el mismo SARIF de SAST, con ids `org.<nombre>`.

Si el perfil es inválido se rechaza completo (no se aplica a medias), se listan los errores por stderr del paso `prepare` con la ruta de cada uno (`rules[0].fix: clave no permitida ...`) y el escaneo base sigue igual.

### Formato: JSON con extensión `.yml`

El archivo es JSON. JSON es YAML válido y Semgrep lo lee sin cambios. Se eligió porque el runtime de OMEGA es solo biblioteca estándar (no trae PyYAML), y porque así no existen anclas, alias ni etiquetas que expandan un archivo chico en uno enorme. Las claves repetidas se rechazan. Si se prefiere YAML para escribirlo, convertirlo a JSON antes de montarlo.

### Qué se valida

| Límite o regla | Valor |
| --- | --- |
| Tamaño del archivo | 64 KiB |
| Reglas por archivo | 50 |
| Patrones por regla | 300 |
| Anidamiento de patrones | 12 niveles |
| Largo de un patrón | 1000 caracteres |
| Largo de una regex | 200 caracteres |
| Largo del mensaje | 500 caracteres |
| Documento | un objeto con la única clave `rules` |
| `id` | `org.` seguido de 3 a 80 caracteres en minúsculas, números, `.`, `-` o `_`; sin repetidos |
| `languages` | `java`, `csharp`, `js`, `javascript`, `ts`, `typescript`, `python` |
| `severity` | `INFO`, `WARNING` o `ERROR` |
| `mode` | `search` o `taint`; una regla taint exige `pattern-sources` y `pattern-sinks` |
| Claves de regla | `id`, `languages`, `severity`, `message`, `mode`, `metadata`, `pattern`, `patterns`, `pattern-either`, `pattern-sources`, `pattern-sanitizers`, `pattern-sinks` |
| Claves de patrón | `pattern`, `pattern-not`, `pattern-inside`, `pattern-not-inside`, `patterns`, `pattern-either`, `metavariable-regex`, `focus-metavariable`, `by-side-effect`, `exact` |
| `metadata` | `category`, `cwe`, `owasp`, `confidence`, `cobertura`, `technology`, con textos de hasta 200 caracteres |

Se rechazan por nombre `fix` y `fix-regex` (reescriben código), `pattern-regex` y `pattern-not-regex`, `metavariable-comparison`, `metavariable-pattern`, `metavariable-analysis`, `pattern-propagators`, `paths` (el alcance lo fija OMEGA), `options` y `join`.

Las regex de `metavariable-regex` se rechazan si no compilan, si tienen cuantificadores anidados como `(a+)+`, anticipaciones (`(?=`, `(?!`, `(?<`) o referencias hacia atrás. Es una heurística de backtracking catastrófico, no una prueba formal; el límite de 200 caracteres y el tamaño total acotan el resto. Semgrep aplica `metavariable-regex` desde el inicio del texto de la metavariable: usar `^\w*Servicio$` y no `Servicio$`.

### Qué no cubre

- Semgrep no ejecuta código del perfil, pero un patrón mal pensado puede dar falsos positivos, o falsos negativos si un sanitizador declarado no sanea de verdad. Revisar el perfil como se revisa código.
- Quien administra el Core puede escribir cualquier regla válida. El perfil no es un canal para usuarios finales.
- Cambiar el perfil cambia los hallazgos de todos los escaneos siguientes. Versionar el archivo en el repositorio de configuración de la organización.

## Taint ruidoso con parámetros de métodos públicos

`motores/semgrep/reglas-ruidosas.yml` (en la imagen, `/reglas/omega-ruidoso.yml`) trata como fuente los parámetros `string` de los métodos públicos de:

- Spring: clases con `@RestController`, `@Controller`, `@Service` o `@Component` (`omega-ruidoso-java-parametro-publico-sql`).
- ASP.NET Core: clases públicas cuyo nombre termina en `Controller`, `Service`, `Servicio`, `Repository` o `Repositorio` (`omega-ruidoso-csharp-parametro-publico-sql`).
- Express y NestJS: métodos de clases con parámetro `string` (`omega-ruidoso-js-parametro-publico-comando`, para JavaScript y TypeScript).

**Es un modo de mayor ruido.** Las reglas normales parten de la solicitud HTTP. Esta parte de los parámetros de cualquier método público, aunque el valor ya haya sido validado por quien lo llama, así que genera más falsos positivos. Todas llevan `confidence: LOW`, `modo: ruidoso` y severidad `WARNING`. El análisis es intra-función. Sirve para auditorías y revisiones dirigidas, no para bloquear un pipeline.

Se activa con `OMEGA_TAINT_RUIDOSO=1` en el Core y el Worker, y solo si el control SAST está seleccionado. Sin esa variable, `scan_command` no agrega `--config /reglas/omega-ruidoso.yml`. El archivo viaja en la imagen del motor (`motores/semgrep/Dockerfile`), así que usar esta opción exige reconstruir la imagen y actualizar su digest (`BASE_IMAGES["semgrep"]` en `omega/engines.py`); con la imagen anterior, que no tiene el archivo, Semgrep falla por el `--config` ausente.

## Verificación

`tests/test_perfil_org.py` cubre el rechazo por tamaño, estructura, claves, ids, lenguajes y regex, el comando de Semgrep con y sin las opciones, un perfil válido que produce un hallazgo real con Semgrep, un perfil inválido que deja el escaneo base intacto, y las reglas ruidosas sobre `tests/fixtures_ruidoso`.
