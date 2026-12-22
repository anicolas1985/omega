# Evaluación de Opengrep frente a Semgrep 1.184.0

Fecha de la medición: 2026-12-16. Es una evaluación: no se cambió nada de lo desplegado (`motores/semgrep/Dockerfile`, `motores/semgrep/reglas.yml` y `omega/engines.py` quedan como estaban).

## Actualización: reparto entre motores

Estado: la doble pasada de este documento es historia. El PR 1 agrega el motor `opengrep` propio, deshabilitado hasta fijar su digest, y el PR 2 quita la segunda pasada de la imagen de Semgrep; la secuencia está en [opengrep-integracion.md](opengrep-integracion.md). Medición del reparto (Semgrep 1.184.0 y Opengrep 2.2.0, 8 CPU, una corrida por celda, `tests/fixtures_flujos`, `tests/fixtures_csharp`, Juice Shop, WebGoat, WebGoat.NET y OWASP BenchmarkJava):

- **Reglas por motor.** `reglas.yml` completo (más `reglas-ruidosas.yml`) corre en Semgrep. Opengrep con `reglas.yml` no encuentra nada que Semgrep no tenga y no parsea 6 reglas (patrones `async function (req, ...)` e `if (...)`, no decoradores), con lo que pierde 4 `omega-negocio-js-idor` en Juice Shop y 1 `omega-java-xxe-sin-deshabilitar` en BenchmarkJava. `reglas-flujos.yml` corre en Opengrep con `--enable-interfile`: 12 de 12 flujos entre archivos en los fixtures, 5 en WebGoat, 1 en Juice Shop, y Semgrep ninguno.
- **Sin pérdidas.** La unión de Semgrep (`reglas.yml`) y Opengrep (`reglas-flujos.yml` con interfile) iguala hallazgo por hallazgo (regla, archivo, línea) a la doble pasada en los 6 objetivos. Los 2 resultados de más de la doble pasada en WebGoat.NET y 1 en `fixtures_csharp` son el mismo hallazgo con distinta columna.
- **Tiempo de pared.** En paralelo, entre 22 % (Juice Shop) y 46 % (WebGoat) menos que la doble pasada, y +0 a +5 s sobre Semgrep solo.
- **CPU.** Con valores por defecto, en paralelo Semgrep perdió 6 hallazgos de `omega-angular-innerhtml-directo` en `ace.js` de WebGoat por el `--timeout` de 5 s (2 de 2 corridas). Con `--jobs 4` en cada motor no se perdió ninguno (4 de 4). El contrato de Opengrep fija `--jobs 2` (límite de CPU del Job); queda abierto medirlo en un clúster real antes de habilitar ambos.
- **Los 4 hallazgos de Juice Shop** que `--enable-interfile` pierde (`omega-flujo-js-sqli` en `data/static/codefixes`) tampoco los daba la doble pasada: no es una regresión del reparto.
- Semgrep ignora por defecto las carpetas `tests/`. Opengrep con `--enable-interfile` también devolvió 0 resultados sobre `tests/fixtures_flujos/java` en el árbol del repositorio (sin interfile da 1). Las muestras se copian fuera de esa carpeta; en el contrato la fuente siempre se monta en `/repo`, así que no afecta a la ejecución.

## Recomendación

**Sí, seguir con Opengrep, pero como motor adicional y en dos pasadas, no como reemplazo directo ni con cross-file como única pasada.**

- Compatibilidad total con las reglas actuales: mismos hallazgos que Semgrep en los fixtures y en los 4 repos del corpus, `errors == []`, SARIF igual en lo que lee OMEGA.
- Es el único de los dos motores gratuitos que detecta flujos entre archivos: 12 de 12 casos vulnerables controlador, servicio, repositorio contra 0 de 12 de Semgrep 1.184.0, sin falsos positivos en los 12 casos seguros.
- Cabe de sobra en los límites del motor (3 GiB, 2 CPU, 900 s): pico de 952 MiB y 24 s en el peor caso medido.
- Dos reparos que obligan a la doble pasada: `--enable-interfile` perdió 4 hallazgos que sí salen sin ese flag (ver «Hallazgos en corpus»), y Opengrep no acepta `--metrics off`, así que el comando de escaneo cambia.

Es licencia LGPL-2.1, código abierto, sin login ni componentes pagos.

## Instalación verificada

| Dato | Valor |
|---|---|
| Release | [opengrep v2.2.0](https://github.com/opengrep/opengrep/releases/tag/v2.2.0), binario `opengrep_linux_x86` (162 MB) |
| SHA-256 | `c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74` |
| Firma | `cosign verify-blob` con `.sig` y `.cert` de la release: `Verified OK`. Identidad exigida: `^https://github.com/opengrep/opengrep/` emitida por `https://token.actions.githubusercontent.com` |
| Cosign usado | v3.1.6, binario cuyo SHA-256 coincide con `cosign_checksums.txt` de su release |

Se descargó a `/projects/sandbox/.bin`, fuera del repo, sin `curl | bash`. La release no publica un archivo de checksums propio: la integridad se apoya en la firma Cosign. Lo descargado se trató como dato no confiable.

## 1. Compatibilidad con las reglas actuales

Se corrió `motores/semgrep/reglas.yml` (53 reglas: Java, JS/TS, Python, Angular, 34 de C# con 7 taint) con ambos motores sobre las muestras de `tests/fixtures_java`, `tests/fixtures_csharp` y `tests/fixtures_angular`.

| Muestras | Hallazgos Semgrep 1.184.0 | Hallazgos Opengrep 2.2.0 | Diferencias | `errors` |
|---|---|---|---|---|
| fixtures_java | 12 | 12 | 0 | `[]` en ambos |
| fixtures_csharp | 67 | 67 | 0 | `[]` en ambos |
| fixtures_angular | 4 | 4 | 0 | `[]` en ambos |

Las diferencias se calcularon sobre (archivo, línea, regla). Con `--taint-intrafile` el resultado es idéntico. Como los tests existentes (`tests/test_reglas_java.py`, `tests/test_reglas_csharp.py`, `tests/test_reglas_angular.py`) validan el conjunto de Semgrep, el de Opengrep los cumple por igualdad.

Diferencia de línea de comandos: Opengrep rechaza `--metrics off` (`unknown option '--metrics'`). Acepta `--disable-version-check`, `--quiet`, `--jobs`, `--sarif`, `--json`. Si se integra, el comando de `omega/engines.py` para este motor tiene que ser otro.

## 2. Ganancia en flujos entre funciones y archivos

Fixtures originales en `tests/fixtures_flujos/` (carpeta nueva; ningún test existente la recorre) con reglas taint propias en `tests/fixtures_flujos/reglas_flujos.yml`. Para cada lenguaje hay una cadena controlador, servicio y repositorio en archivos distintos, y el sumidero (consulta SQL armada por concatenación) está en el repositorio:

| Caso | Qué prueba | Esperado |
|---|---|---|
| v0 | Control: fuente y sumidero en la misma función | detecta |
| v1 | Pasa el valor tal cual por el servicio | detecta |
| v2 | El servicio recorta y arma el valor, sin sanearlo | detecta |
| v3 | Dos niveles de servicio antes del repositorio | detecta |
| s1 | Repositorio con consulta parametrizada | no detecta |
| s2 | El servicio convierte a entero (sanitizador) | no detecta |
| s3 | Al repositorio llega una constante | no detecta |

Lenguajes y marcos: Java/Spring (`@RequestParam`), C#/ASP.NET Core (`[FromQuery]`), JS/Express (`req.query`) y Python/Flask (`request.args`). Las reglas declaran `taint_intrafile` y `taint_interfile`; solo Opengrep las usa.

Detecciones sobre los 4 lenguajes (4 control, 12 vulnerables entre archivos, 12 seguros):

| Motor y modo | Control v0 (de 4) | Vulnerables v1 a v3 (de 12) | Falsos positivos s1 a s3 (de 12) |
|---|---|---|---|
| Semgrep 1.184.0 | 4 | **0** | 0 |
| Opengrep, modo por defecto | 4 | **0** | 0 |
| Opengrep `--taint-intrafile` | 4 | **0** | 0 |
| Opengrep `--enable-interfile` | 4 | **12** | **0** |

Por lenguaje, Opengrep con `--enable-interfile` detectó 3 de 3 en Java, C#, JS y Python. Con `--dataflow-traces` el SARIF trae el recorrido completo (ej. Python v3: 9 pasos en `controlador.py`, `servicio.py` y `repositorio.py`).

Límite de la medición: una sola clase de vulnerabilidad (SQL por concatenación), una fuente y un sumidero por lenguaje, 3 casos seguros. Sirve para demostrar que el motor sigue flujos entre archivos y respeta sanitizadores, no para estimar una tasa de falsos positivos general. No se probó FastAPI ni el resto de las clases de `reglas.yml` en modo interfile.

## 3. Hallazgos en corpus

Corpus fuera del repo en `/projects/sandbox/bench/`: [OWASP BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava) (2773 archivos de código), [WebGoat](https://github.com/WebGoat/WebGoat) (793), [Juice Shop](https://github.com/juice-shop/juice-shop) (676) y [WebGoat.NET](https://github.com/jerryhoff/WebGoat.NET) (240; verificado con la API de GitHub: existe, no está archivado, aplicación ASP.NET deliberadamente vulnerable de OWASP, sin actividad desde 2023).

Hallazgos de `reglas.yml` (SARIF):

| Repo | Semgrep | Opengrep | Solo uno de los dos |
|---|---|---|---|
| BenchmarkJava | 305 | 305 | 0 |
| WebGoat | 55 | 55 | 0 |
| Juice Shop | 33 | 33 | 0 |
| WebGoat.NET | 78 | 78 | 0 |

Con las reglas de flujo de `reglas_flujos.yml` sumadas (`ogf` = Opengrep con `--enable-interfile`, `sgf` = Semgrep):

| Repo | Semgrep + flujos | Opengrep + flujos y `--enable-interfile` | Observación |
|---|---|---|---|
| BenchmarkJava | 305 | 305 | Ninguna de las reglas de flujo aplica: Benchmark lee con `request.getParameter`, no con `@RequestParam` |
| WebGoat | 56 (+1) | 60 (+5) | Opengrep suma 4 en `SqlInjectionLesson2`, `5a`, `8` y `10` (flujo `completed` hacia `injectableQuery`, en el mismo archivo, con traza en el SARIF) |
| Juice Shop | 38 (+5) | 34 (+1) | **Con `--enable-interfile` Opengrep perdió 4 en `data/static/codefixes/*.ts`**. Sin ese flag (solo las reglas de flujo) detecta los 5, igual que Semgrep |
| WebGoat.NET | 78 | 78 | Ninguna regla de flujo aplica a C# aquí |

No se revisó a mano cada uno de los 4 hallazgos nuevos de WebGoat; por el código (`@RequestParam String query` llega a `statement.executeQuery(query)`) son verdaderos positivos, y WebGoat es una app vulnerable a propósito. La pérdida en Juice Shop se reprodujo con solo las reglas de flujo (1 hallazgo con `--enable-interfile`, 5 sin él). No se investigó la causa. Opengrep avisa que algunos objetivos quedan fuera del grafo interfile y que la búsqueda se corta a profundidad 3. Por eso la recomendación es correr dos pasadas y unir resultados.

Recuento de corpus de BenchmarkJava: no se comparó contra `expectedresults` de OWASP Benchmark, así que no hay tasa de verdaderos y falsos positivos para esas 2773 pruebas.

## 4. Recursos

Medido con un envoltorio que fija 2 CPU (`sched_setaffinity`), plazo de 900 s y suma el RSS de todo el árbol de procesos cada 0,2 s. No había `/usr/bin/time` ni `taskset` en el sandbox. El límite de 3 GiB no se aplicó con cgroup: se compara el pico medido. Máquina de 8 CPU y 30 GB, una corrida por celda (sin repeticiones, la variación de tiempo no está medida).

| Repo | Semgrep `reglas.yml` | Opengrep `reglas.yml` | Opengrep + flujos + `--enable-interfile` | Semgrep + flujos |
|---|---|---|---|---|
| BenchmarkJava | 37,6 s, 379 MiB | 8,2 s, 210 MiB | 23,6 s, 952 MiB | 36,2 s, 382 MiB |
| WebGoat | 10,6 s, 625 MiB | 5,0 s, 422 MiB | 12,2 s, 649 MiB | 11,0 s, 633 MiB |
| Juice Shop | 5,7 s, 583 MiB | 2,8 s, 467 MiB | 3,9 s, 496 MiB | 6,7 s, 593 MiB |
| WebGoat.NET | 5,8 s, 355 MiB | 1,0 s, 190 MiB | 1,7 s, 223 MiB | 5,5 s, 356 MiB |

Todo termina con código 0, muy por debajo de 900 s y de 3 GiB (peor caso 952 MiB, un 31 % del límite). El binario pesa 162 MB, que se suman a la imagen del motor. Los repos son medianos: no se midió un monorepo de cientos de miles de archivos, donde el modo interfile crece más.

## 5. SARIF y normalización en OMEGA

`omega/analisis.py` (función `analyze`, rama `motor == "semgrep"`) lee de cada `runs[].results[]`: `ruleId`, `locations[0].physicalLocation.artifactLocation.uri` y `region.startLine`, `level` (por defecto `warning`), `message.text`, y de `runs[].tool.driver.rules[]` el `help` o `fullDescription`. La identidad del hallazgo es el hash de (motor, regla, archivo, línea). **No lee `codeFlows`.**

| Aspecto | Semgrep 1.184.0 | Opengrep 2.2.0 |
|---|---|---|
| Versión SARIF | 2.1.0 | 2.1.0 |
| `tool.driver.name` | `Semgrep OSS` | `Opengrep` |
| `ruleId` | prefijo por ruta del config más id | mismo formato |
| `locations`, `message`, `rules[].help` | presentes | presentes |
| Los 4 repos, `reglas.yml` | | claves (regla, archivo, línea), `level`, mensaje y ayuda **idénticos** en los 305, 55, 33 y 78 hallazgos |
| `codeFlows` | no | solo con `--enable-interfile` y reglas taint con traza; en WebGoat, 5 de 60 hallazgos |
| `invocations[].toolExecutionNotifications` | errores de sintaxis | además avisos `SemgrepWarning` sobre el grafo interfile |

Conclusión: el normalizador actual consume el SARIF de Opengrep sin cambios. Los hallazgos de flujo salen en el sumidero (el repositorio), y el mismo sumidero alcanzado por dos fuentes colapsa en uno solo por la identidad (regla, archivo, línea). Si se quiere mostrar la traza, hay que ampliar `analisis.py` para leer `codeFlows`; no es necesario para detectar. Una regla nueva de flujo hay que clasificarla en `_capacidad_semgrep`, que hoy solo reconoce `omega-csharp-flujo-` como «Flujo de datos».

## Qué no se pudo medir

- Un repo .NET con flujos entre archivos: WebGoat.NET no usa los patrones de las reglas de flujo, y las pruebas de C# salen solo de los fixtures.
- Falsos positivos en miles de casos seguros (no se contrastó con la verdad de OWASP Benchmark).
- FastAPI y otras clases de vulnerabilidad en modo interfile.
- Memoria bajo cgroup real de 3 GiB y repeticiones para estimar la variación.
- La causa de los 4 hallazgos perdidos en Juice Shop con `--enable-interfile`.

## Cómo repetirlo

```
cosign verify-blob --certificate c.pem --signature opengrep_linux_x86.sig \
  --certificate-identity-regexp '^https://github.com/opengrep/opengrep/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com opengrep_linux_x86
opengrep scan --config tests/fixtures_flujos/reglas_flujos.yml --enable-interfile --json --quiet <copia de tests/fixtures_flujos>
semgrep scan --config tests/fixtures_flujos/reglas_flujos.yml --json --metrics off --quiet <copia de tests/fixtures_flujos>
```

`c.pem` es el contenido de `opengrep_linux_x86.cert` decodificado de base64. Las muestras se copian a una carpeta temporal porque los motores ignoran carpetas llamadas `tests`.
