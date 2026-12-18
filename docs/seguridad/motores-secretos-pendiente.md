# Motores de secretos (gitleaks y TruffleHog): intento y pendientes

Estado: sin código en esta PR. Documento de traspaso para continuar el trabajo en otra sesión.

## Qué se quería hacer

Sumar dos motores adicionales de la distribución OMEGA, ambos de la capacidad «Secretos»:

- **gitleaks** (licencia MIT): escaneo offline de archivos del repo.
- **TruffleHog** (AGPL-3.0): escaneo offline con `--no-verification`, para no contactar ningún servicio con las credenciales encontradas.

Ambos deben correr dentro del Job sellado de OMEGA, con imagen fijada por digest, sin red y con el repo en solo lectura. Su salida se normaliza a `{"findings": [...]}` sin conservar el valor del secreto ni el texto que lo contiene.

## Qué se avanzó

- Se leyó la cadena existente: `motores/adicionales/run.py`, `Dockerfile`, `publicar.py`, `omega/extended.py`, `omega/engines.py`, `omega/web/control_library.py`, `omega/analisis.py` y la política de admisión.
- Los motores de la distribución histórica (`escaner` en `/opt/secops/app`) no están en este repo, así que los motores nuevos invocan el binario directamente, igual que `nuget`.
- Imágenes oficiales elegidas (Docker Hub, sin acceso a GitHub Releases desde la sesión):
  - `zricethezav/gitleaks:v8.30.1`, digest linux/amd64 `sha256:b109bc5f8f76a38196a3e413704fc5b9e3c32360bce4e4b603bd6f45b3721dbb`, binario en `/usr/bin/gitleaks`.
  - `trufflesecurity/trufflehog:3.100.1`, digest linux/amd64 `sha256:1137fe45b8cebc8d44a78ec699d7a976fd5b143ee4a9f47576a4674422c861ee`, binario en `/usr/bin/trufflehog`.
  - Se eligió 3.100.1 y no 3.100.2 porque la 3.100.2 es del día anterior.
- Cambios previstos: normalizador de hallazgos, despacho en `run.py`, `COPY --from` de los binarios en el Dockerfile, entradas en `CATALOG` y en el control library, matriz del workflow, y las listas de imágenes, comandos y volúmenes de `infra/k8s/omega-exec/job-admission.yaml`.
- `docs/api/openapi.json` se regeneró con `python3 -m omega.openapi especificacion`.

## Dónde se detuvo

1. **Política de firmas (`ops/omega/firmas.json`)**: `tests/test_verificar_firmas.py` falla porque ambas imágenes no están declaradas. No tienen firma cosign publicada (los tags `.sig` dan 404), así que no pueden ir a `politica`. Ponerlas en `sobre_base_oficial` describiría como «base oficial» a publicadores de terceros, y eso es una decisión de confianza que queda pendiente.
2. **Admisión**: los cambios en `job-admission.yaml` no se probaron contra un clúster. Requieren validación con `ops/omega/test-admission.sh`.
3. **CI**: el workflow de imágenes solo corre en `push` a `main`, así que los digests de `extended_lock.json` no existen hasta mergear. Los motores quedan deshabilitados hasta entonces.
4. **Pruebas**: con los cambios aplicados, la suite completa no se terminó de correr en esta sesión. Las pruebas nuevas de normalización pasaron (8 de 8).

## Decisiones pendientes

- ¿Se acepta que las imágenes de Docker Hub de terceros sean fuente de binarios? Alternativas: compilar desde fuente, o un mirror propio con su propia firma.
- ¿Se agregan a `firmas.json` como `politica` con identidad esperada, o se acepta una entrada explícita en `sobre_base_oficial` con nota?
- ¿Se valida la política de admisión con el clúster antes de mergear?

## Siguiente paso sugerido

1. Resolver la decisión de confianza sobre las imágenes.
2. Reaplicar los cambios de código y correr `python3 -m unittest discover -s tests -p 'test_*.py'`.
3. Correr `ops/omega/test-admission.sh` contra un clúster de prueba.
4. Mergear para que CI construya las imágenes y publique los digests en `extended_lock.json`.
