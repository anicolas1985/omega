# Integración de Opengrep en el motor Semgrep

Sigue la recomendación de [evaluacion-opengrep.md](evaluacion-opengrep.md). Opengrep (LGPL-2.1, sin login ni componentes pagos) suma flujos de datos entre archivos que Semgrep 1.184.0 no ve (12 de 12 contra 0 de 12 en los fixtures de `tests/fixtures_flujos`).

## Diseño

Se mantiene el motor `semgrep` y la imagen `omega-v2-semgrep`. No hay motor nuevo, así que no cambian `infra/k8s/omega-exec/job-admission.yaml`, los contratos ni la capacidad SAST.

- **El comando del contrato no cambia** (`semgrep scan --config /reglas/omega.yml --sarif --output /salida/semgrep.sarif --metrics off ...`). La imagen reconstruida trae `/opt/omega-bin/semgrep`, un envoltorio (`motores/semgrep/omega_semgrep.py`) que va primero en el `PATH` y toma ese nombre. El Semgrep real queda en `/usr/local/bin/semgrep`.
- **Por qué un envoltorio con el mismo nombre**: la política de admisión exige `command[0] == 'semgrep'` para esta imagen, y `scan_command` arma la lógica por índice de `--config` (reglas de datos, perfil de la organización, taint ruidoso). Cambiar el comando obligaba a tocar los dos y dejaba el manifiesto atado a la imagen nueva.
- **Sin gate ni orden de merge forzado**: con el digest viejo el comando corre Semgrep a secas; con la imagen nueva corre el envoltorio. El mismo manifiesto sirve para las dos, así que no queda inconsistente en ningún momento.

## Qué hace el envoltorio

Con `scan --sarif --output X` corre dos pasadas y escribe `X`; con cualquier otro argumento delega en Semgrep (por ejemplo `--json` en el CI o `--version`).

1. **Semgrep** con los mismos argumentos. Es la referencia: Opengrep no parsea 6 reglas de decoradores de JS/TS de la etapa B (`omega-negocio-js-carrera`, `-js-idor`, `-js-salto-estado`, `-ts-idor`, `-ts-mass-assignment`, `-ts-precio-cliente`). Esto es nuevo respecto de la evaluación, que midió antes de agregarlas.
2. **Opengrep con `--enable-interfile`**, las mismas `--config` más `/reglas/omega-flujos.yml` (`omega-flujo-{java,csharp,js,python}-sqli`). Quita `--metrics` (lo rechaza) y `--disable-version-check` (sin efecto). Sale con código 2 por esas 6 reglas pero deja los hallazgos del resto; se aceptan sus resultados.

Unión: los resultados de la pasada 2 se suman a los de la 1 salvo que repitan `ruleId`, archivo y región; se rearman `rules` y `ruleIndex`. Como Semgrep corre sin el flag, no se pierden los 4 hallazgos de Juice Shop que interfile omitía.

Tolerancia: si una pasada falla, no entrega SARIF válido o se pasa del plazo, se conserva la otra. Solo si fallan las dos sale con código 2 y sin archivo, igual que un Semgrep roto. Plazo total `OMEGA_SEMGREP_PLAZO` (780 s por defecto, bajo los 900 s del motor); Semgrep puede usar hasta 60 % y Opengrep el resto. La medición del peor caso fue 37,6 s de Semgrep más 23,6 s de Opengrep con 2 CPU y 952 MiB de pico.

`omega/analisis.py` no cambia en el contrato: `_capacidad_semgrep` clasifica `omega-flujo-*` como «Flujo de datos» (además de `omega-csharp-flujo-*`).

## Binario verificado

El `Dockerfile` baja `opengrep_linux_x86` v2.2.0 con `ADD --checksum=sha256:...` (`c5c4eaa1...3a74`, el del binario verificado con Cosign). La release no publica checksums, así que el hash sale del binario verificado. El workflow `omega-semgrep-imagen.yml` repite la verificación en cada publicación: baja Cosign 3.1.6 (hash fijo), corre `verify-blob` con identidad `^https://github.com/opengrep/opengrep/` y emisor `https://token.actions.githubusercontent.com`, y compara el hash con el del `Dockerfile`. Antes de publicar también exige: caso Java, casos C# y un flujo entre archivos (`omega-flujo-java-sqli`) con el comando real del contrato.

## Qué no se pudo probar acá

No hay Docker en el sandbox: la imagen no se construyó y el `ADD --checksum` y el workflow no se ejecutaron. El envoltorio sí se corrió en el host con Semgrep 1.184.0 y el Opengrep 2.2.0 reales sobre una copia de los fixtures Java y de flujos: salieron los hallazgos de reglas.yml más 4 de `omega-flujo-java-sqli`. Quedan los tests unitarios con binarios falsos (`tests/test_envoltorio_semgrep.py`).

## Pasos posteriores al merge

1. El merge a `main` dispara `omega-semgrep-imagen.yml`; si construye y pasa las pruebas, publica `omega-registry.invalid/omega/omega-v2-semgrep:<sha12>` y muestra el digest en el resumen del job.
2. Hecho: el digest `sha256:869b9c498a89d8199d1af11c7af0f24e7e56caceb6fd8b0915748a7507e07d50` (imagen `omega-registry.invalid/omega/omega-v2-semgrep:6e84dd7b228d`) está fijado en `BASE_IMAGES["semgrep"]` de `omega/engines.py`. No hay otros manifiestos que lo repitan.
3. Desde ese cambio el despliegue corre la imagen nueva con el envoltorio de dos pasadas.
4. Pendiente: investigar los 4 hallazgos que interfile pierde en Juice Shop, y evaluar si Opengrep llega a parsear las 6 reglas JS/TS (hoy genera un aviso por regla en stderr).

## Evidencia por ejecución

Con la nueva imagen, el SARIF combinado incluye `runs[0].properties.omegaPasadas` con las claves `semgrep` y `opengrep`. `ok` indica código cero y SARIF disponible, `partial` indica resultados recuperados con código distinto de cero y `failed` indica que la pasada no aportó SARIF utilizable. Una sola pasada útil conserva los hallazgos. Si fallan ambas, el motor falla. Un SARIF antiguo sin esa propiedad no permite confirmar ambas pasadas.

La construcción de la imagen exige Semgrep correcto y el hallazgo de flujo Java entre archivos de OpenGrep. Se admite un resultado parcial de OpenGrep por las seis reglas de decoradores incompatibles que procesa Semgrep. La imagen debe publicarse y fijarse por digest antes de atribuir este comportamiento al servidor.

## Indicios de comportamiento sospechoso

El perfil SAST incluye nueve reglas informativas de importación para Python, JavaScript y TypeScript. Señalan bibliotecas de lectura de cookies de navegador, captura de teclado o pantalla, acceso al portapapeles y minería en JavaScript. Son pistas para revisión humana. Una dependencia puede tener uso legítimo y su importación por sí sola no demuestra ejecución ni actividad maliciosa. Estas reglas no inspeccionan binarios, dependencias transitivas ni cargas dinámicas.

La construcción verifica coincidencias por archivo y línea y rechaza falsos positivos en los controles de `tests/fixtures_indicios`. Las muestras se analizan como texto, sin instalar ni ejecutar sus importaciones.
