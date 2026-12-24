# Reglas OWASP de Opengrep

Biblioteca de reglas abiertas para el motor Opengrep, en `motores/opengrep/reglas-owasp/`. Complementa `reglas-flujos.yml` (flujos entre archivos) y las reglas de Semgrep. Estado: **informativas**; el motor todavía no las ejecuta (ver "Secuencia de activación").

## Fuente y licencia

- Repositorio: [opengrep/opengrep-rules](https://github.com/opengrep/opengrep-rules), commit `f1d2b562b414783763fd02a6ed2736eaed622efa`.
- Tarball: `https://codeload.github.com/opengrep/opengrep-rules/tar.gz/<commit>`, SHA-256 `9a5f1cd5c625418cc1c776120123e2d4371df9bb66e099426b17c3488e13619d` (el generador lo verifica).
- Licencia: LGPL-2.1 con la condición *Commons Clause* v1.0, que prohíbe **vender** el software a terceros. OMEGA las usa de forma interna, empaquetadas en su imagen de escaneo, sin venderlas ni redistribuirlas por separado. Texto en `LICENSE` y aviso en `NOTICE`. Si el uso cambiara (venta o servicio a terceros), hay que revisarlo con legal.
- Excluidas: reglas con licencia propietaria (*Semgrep Rules License* / "proprietary license - copyright Semgrep, Inc."). En este commit es una: `java/lang/security/audit/xss/no-direct-response-writer.yaml`.

## Decisión: vendorizadas en el repo

Las reglas generadas se versionan en el repo (1,0 MB, menos que el umbral de 2 MB). Así el build de la imagen no necesita red para ellas, la revisión de un PR muestra qué cambió y no hay descarga en runtime. La alternativa (bajarlas en el Dockerfile con checksum) agrega una dependencia de red al build y oculta el contenido en la revisión.

Regenerar: `python3 motores/opengrep/reglas-owasp/generar.py [--origen DIR] [--validar]`. El script (stdlib y PyYAML) baja el tarball, verifica el SHA-256, filtra y normaliza. La salida es determinista.

## Qué se conserva

- Lenguajes: C#, Java, JavaScript, TypeScript y Python. Se descartan reglas `generic`, `regex`, `yaml` y Kotlin que viven en esos directorios (35).
- Categorías OWASP Top 10 2021: A01, A02, A03, A05, A07, A08 y A10, más path traversal (CWE-22/23/36) y open redirect (CWE-601). Se descartan 203 reglas de otras categorías.
- Sin archivos de prueba ni fixtures (solo `*.yaml` de reglas). Las 527 reglas cargan sin errores con `opengrep scan --error --json` sobre un directorio vacio (exit 0, `errors` vacio; `--validate` no sirve sin red), con Opengrep 2.2.0.
- Metadata normalizada por regla: `owasp` (`A03:2021`), `cwe` (`CWE-89`), `lenguaje`, `omega_severidad` (original), `omega_confianza`, `omega_fuente` (`opengrep-rules@f1d2b562b414`), `omega_estado: informativa`, `omega_taint`.
- Ids con prefijo `ogr-<lenguaje>-`, distinto de `omega-*` y de los ids de Semgrep.
- Modo informativo: `severity: INFO` (SARIF `note`, que OMEGA lee como severidad informativa). La severidad original queda en `omega_severidad`. Al calibrar una regla se vuelve a subir su `severity` y se cambia `omega_estado`.

## Conteo

| Lenguaje | Reglas | Taint | A01 | A02 | A03 | A05 | A07 | A08 | A10 |
|---|---|---|---|---|---|---|---|---|---|
| C# | 39 | 11 | 6 | 6 | 5 | 3 | 4 | 11 | 4 |
| Java | 97 | 19 | 9 | 26 | 37 | 11 | 5 | 8 | 1 |
| JavaScript | 139 | 61 | 14 | 9 | 70 | 11 | 8 | 9 | 19 |
| TypeScript | 14 | 5 | 3 | 2 | 7 | 0 | 2 | 0 | 0 |
| Python | 238 | 55 | 21 | 54 | 114 | 19 | 11 | 14 | 5 |
| **Total** | **527** | **151** | | | | | | | |

Una regla puede llevar varias categorías, por lo que las columnas OWASP suman más que el total.

## Mediciones

`opengrep scan --config motores/opengrep/reglas-owasp --enable-interfile --jobs 2` (8 CPU en el sandbox, 2 jobs), todas con exit 0:

| Objetivo | Archivos de código | Tiempo | Hallazgos | De reglas taint | Reglas distintas |
|---|---|---|---|---|---|
| tests/fixtures_csharp | 2 | <1 s | 20 | 7 | 8 |
| tests/fixtures_flujos | 83 | 2 s | 21 | 13 | 7 |
| tests/fixtures_java | 2 | 1 s | 7 | 1 | 7 |
| WebGoat | 793 | 81 s | 347 | 35 | 28 |
| WebGoat.NET | 169 | 1 s | 74 | 64 | 6 |
| BenchmarkJava | 2773 | 48 s | 1635 | 948 | 21 |
| juice-shop | 676 | 27 s | 64 | 16 | 21 |

Ruido: en WebGoat, 199 de 347 hallazgos son `jquery-insecure-selector` y `jquery-insecure-method` (JavaScript del front). En BenchmarkJava, 377 `tainted-sql-from-http-request`, 285 `httpservlet-path-traversal` y 218 `weak-random` dominan; el benchmark es sintético y trae casos malos a propósito. En juice-shop, 17 son `prototype-pollution-assignment`. Esa concentración en pocas reglas es la razón del modo informativo: se calibra regla por regla antes de que el gate las cuente.

Los hallazgos con CWE se unen con los de Semgrep por ruta, línea y CWE (`omega/analisis.py`, `unir_sast`); no hizo falta cambiarlo. `tests/test_opengrep_reglas_owasp.py` comprueba que, con Semgrep y las reglas nuevas más `omega-flujos`, no queda ninguna fila repetida en (ruta, línea, CWE).

## Secuencia de activación

El digest de `omega/extended_lock.json` apunta a la imagen sin estas reglas. Si el comando del contrato apuntara a `/reglas/owasp` hoy, el Job fallaría. Por eso este PR **no** modifica `CONTRACTS["opengrep"]` en `omega/engines.py`.

1. Merge de este PR a `desa`. El Dockerfile copia las reglas a `/reglas/owasp/` y el workflow `omega-opengrep-imagen.yml` valida esas reglas sin red (`scan --error --json` sobre un directorio vacio) antes de publicar.
2. El CI publica la imagen nueva (`omega-v2-opengrep`) y la firma.
3. PR atómico que fija el digest nuevo en `omega/extended_lock.json` y agrega `--config /reglas/owasp` al comando de `omega/engines.py` (y a `tests/test_opengrep_paralelo.py`), como en #416 y #418/#424.
4. Calibración: subir la severidad regla por regla (`omega_estado`) según falsos positivos medidos.
