# Integración de Opengrep

> **Estado: arquitectura final, pendiente de habilitar.** Opengrep es un motor `opengrep` propio, con imagen propia, que corre en paralelo con Semgrep. Semgrep vuelve a ser solo Semgrep. El motor queda **deshabilitado** hasta fijar su digest (sin entrada en `omega/extended_lock.json`); eso ocurre en el PR 3.

## Arquitectura

Dos motores independientes, sin dependencia entre sí en el DAG, cada uno con su Job, su SARIF y su estado de ejecución:

- `semgrep` escribe `semgrep.sarif` (reglas `reglas.yml` y `reglas-ruidosas.yml`).
- `opengrep` escribe `opengrep.sarif` (reglas de flujos entre archivos).
- `omega/analisis.py` toma los hallazgos de cada SARIF con su motor (`semgrep` u `opengrep`) y `unir_sast` junta en una fila los que coinciden en ruta, línea y CWE, con `motores: ['opengrep', 'semgrep']`, sin duplicados y con la identidad estable de #399. Las cuatro reglas de flujos declaran `CWE-89` para poder coincidir con las reglas SAST de Semgrep.
- El estado de cada motor es el de su ejecución (estados del DAG). La interfaz de la evaluación (pestaña Informes, «Evidencia cruda») muestra «Semgrep: <estado> · Opengrep: <estado>». Para evidencia histórica con `omegaPasadas` muestra el estado de la pasada, rotulado «(evidencia anterior)».
- Tests: `tests/test_sast_dos_motores.py` (fila única sobre `tests/fixtures_flujos`, `tests/fixtures_csharp` e historia), `tests/test_semgrep_solo.py`, `tests/test_opengrep_paralelo.py`, `tests/ui_e2e.py` (navegador).

- **Contrato** (`omega/engines.py`): `opengrep scan --config /reglas/omega-flujos.yml --enable-interfile --jobs 2 --sarif --output /salida/opengrep.sarif --quiet /repo`. Salida `opengrep.sarif`, capacidad «Flujo de datos», `depends: []`. Sin `--metrics` (Opengrep lo rechaza). Como carga solo `omega-flujos.yml`, que parsea completo, el código de salida 0 es una señal fiable.
- **Control** `opengrep`, «Flujo de datos entre archivos · Opengrep». Lenguajes: Python, JavaScript, TypeScript, Java y C#.
- **Imagen** `omega-v2-opengrep` (`motores/opengrep/Dockerfile`): la misma base fijada por digest que la imagen de Semgrep y el binario v2.2.0 verificado con Cosign por el workflow de Opengrep, sin Python del producto ni Semgrep. Usuario 10001, `WORKDIR /tmp`, `ENTRYPOINT ["opengrep"]`. Publicación: `.github/workflows/omega-opengrep-imagen.yml`.
- **Admisión** (`infra/k8s/omega-exec/job-admission.yaml` y el overlay `desa`): imagen `opengrep@sha256:...` solo con `command[0] == 'opengrep'`, nombre de PVC y de transferencia propios, mismos límites que Semgrep.
- **Reglas**: `motores/opengrep/reglas-flujos.yml`, copiada a la imagen como `/reglas/omega-flujos.yml`.

| Reglas | Motor |
|---|---|
| `motores/semgrep/reglas.yml` (136 reglas, `/reglas/omega.yml`) | Semgrep |
| `motores/semgrep/reglas-ruidosas.yml` | Semgrep |
| `motores/opengrep/reglas-flujos.yml` (4 reglas taint, `/reglas/omega-flujos.yml`) | Opengrep con `--enable-interfile` |

Las 6 reglas que Opengrep no parsea (`omega-negocio-js-idor`, `-js-carrera`, `-js-salto-estado`, `-ts-idor`, `-ts-mass-assignment`, `-ts-precio-cliente`) usan patrones `async function (req, ...) {...}` e `if (...) {...}`, no decoradores. Por eso siguen en Semgrep.

### Estado hasta el PR 3

Con el PR 2 la imagen de Semgrep en el código ya no trae Opengrep, pero el digest fijado en `BASE_IMAGES["semgrep"]` sigue siendo el de la imagen vieja con las dos pasadas. Por eso no se habilita Opengrep hasta el PR 3: los flujos se reportarían dos veces.

### CPU y paralelismo

Cada Job tiene límite de 2 CPU (`kube.py`; `OMEGA_DOCKER_CPUS` en Docker local, 2 por defecto). Opengrep usa 8 hilos por defecto sin mirar el límite del cgroup, así que el contrato fija `--jobs 2`. En la medición con 8 CPU compartidas, Semgrep perdió 6 hallazgos de `ace.js` (WebGoat, regla `omega-angular-innerhtml-directo`) por superar el `--timeout` de 5 s cuando competía con Opengrep sin `--jobs`; con `--jobs 4` en cada motor no se perdieron.

Medición del PR 2 con el contrato final (Opengrep `--jobs 2`, Semgrep sin `--jobs`, 8 CPU, WebGoat, 2 corridas): Semgrep dio los 55 resultados completos y Opengrep 5, sin `Timeout`. Riesgo abierto para el PR 3: el contrato de Semgrep no cambia y sigue sin `--jobs`, y la medición no pudo repetirse con cgroups de 2 CPU en un clúster real. Al habilitar ambos motores hay que revisar en el clúster que Semgrep no pierda hallazgos por timeout; la salida es fijar `--jobs 2` también en Semgrep (cambio de contrato y de la política de admisión) o subir `--timeout`.

Cupo del Worker (`OMEGA_WORKER_MAX_MOTORES`): 3 por defecto y en Kubernetes, 2 en `docker/compose.yaml`. Con 3, Semgrep, Opengrep y cdxgen arrancan juntos. Con 2 en Docker local, arrancan juntos Semgrep y Opengrep si no hay cdxgen; si se elige también cdxgen, el tercer motor espera un lugar. Se deja el 2 de Docker local porque cada Job puede usar 2 CPU y una máquina de escritorio con 4 CPU se saturaría con 3. `tests/test_opengrep_paralelo.py` prueba los tres casos.

## Secuencia de PRs y pasos posteriores al merge

Los tres cambios se hacen en orden para que nunca falten los flujos entre archivos ni corran dos veces.

1. **PR 1**: motor `opengrep` propio, imagen y workflow, deshabilitado. Semgrep sin cambios.
2. **PR 2** (rama apilada `opengrep-motor-2`): Semgrep sin la segunda pasada (imagen sin Opengrep ni envoltorio), correlación por motor y presentación de dos motores. No fija digests.
3. **Merge de PR 1 y PR 2 a `desa`**: el CI publica `omega-v2-opengrep` (`omega-opengrep-imagen.yml`) y la nueva `omega-v2-semgrep` (`omega-semgrep-imagen.yml`).
4. **Tomar los digests** de las dos corridas (resumen del job, «Imagen publicada»):
   ```
   gh run list --workflow omega-opengrep-imagen.yml --branch desa --limit 1
   gh run view <id> --log | grep "Imagen publicada"
   gh run list --workflow omega-semgrep-imagen.yml --branch desa --limit 1
   gh run view <id> --log | grep "Imagen publicada"
   ```
5. **PR 3, atómico**: en un solo cambio, el digest nuevo de Semgrep en `BASE_IMAGES["semgrep"]` de `omega/engines.py` y la clave `"opengrep"` con su digest en `omega/extended_lock.json`. Fijando solo el de Opengrep, los flujos se reportan dos veces (el Semgrep viejo aún corre las dos pasadas); fijando solo el de Semgrep, los flujos entre archivos desaparecen. Después: `python3 -m omega.engines` y la suite completa.
6. **Verificación posterior**: `python3 -m omega.engines` lista `opengrep`; evaluar un repositorio con flujos entre archivos (`tests/fixtures_flujos`) y comprobar que cada hallazgo de flujo trae `motores` con `opengrep` y aparece una sola vez; revisar en el clúster que Semgrep no pierda hallazgos por timeout (ver «CPU y paralelismo»).

No se inventan digests: ninguno de los dos está fijado todavía. Comparación de tiempos y hallazgos entre Semgrep solo, Opengrep solo, ambos en paralelo y la pasada doble: ver la sección «Actualización: reparto entre motores» de [evaluacion-opengrep.md](evaluacion-opengrep.md).

No hay Docker en el sandbox: las dos imágenes y los dos workflows no se construyeron ni ejecutaron localmente. Los binarios de Semgrep 1.184.0 y Opengrep 2.2.0 sí corrieron en el host con los comandos del contrato, y de ahí salen los SARIF de `tests/fixtures_sarif_motores/`.

## Historia: envoltorio de dos pasadas (hasta el PR 2)

Antes del PR 2 la imagen de Semgrep traía `/opt/omega-bin/semgrep`, un envoltorio (`omega_semgrep.py`, eliminado) con el mismo nombre que el comando del contrato. Corría Semgrep y después Opengrep con `--enable-interfile` y las reglas de flujos, y unía los dos SARIF. Cada resultado llevaba `properties.omegaEngines` y el run `properties.omegaPasadas` (`ok`, `partial` o `failed` por pasada). El PR 2 elimina el envoltorio y el binario de Opengrep de esa imagen.

Mientras el digest de Semgrep siga siendo el de la imagen vieja (hasta el PR 3), la evidencia nueva sigue trayendo esas propiedades. `omega/analisis.py` las lee: una pasada que no esté en `ok` marca la evaluación como parcial, y los resultados sin `omegaEngines` quedan «sin atribución». Un SARIF de Semgrep sin `omegaPasadas` es el caso normal desde el PR 3 y no genera avisos.

## Indicios de comportamiento sospechoso

El perfil SAST incluye nueve reglas informativas de importación para Python, JavaScript y TypeScript. Señalan bibliotecas de lectura de cookies de navegador, captura de teclado o pantalla, acceso al portapapeles y minería en JavaScript. Son pistas para revisión humana. Una dependencia puede tener uso legítimo y su importación por sí sola no demuestra ejecución ni actividad maliciosa. Estas reglas no inspeccionan binarios, dependencias transitivas ni cargas dinámicas.

La construcción verifica coincidencias por archivo y línea y rechaza falsos positivos en los controles de `tests/fixtures_indicios`. Las muestras se analizan como texto, sin instalar ni ejecutar sus importaciones.
