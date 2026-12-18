# Motores de secretos: Gitleaks y TruffleHog

Estado: integración implementada; falta publicar las imágenes en el runner OMEGA y registrar sus digests.

## Diseño

- Gitleaks `v8.30.1` (MIT) y TruffleHog `v3.100.1` (AGPL-3.0) se descargan desde sus releases oficiales como archivos Linux amd64. El workflow valida SHA-256 antes de extraerlos y construir imágenes OMEGA derivadas de la base histórica fijada por digest.
- Ambos motores corren en Jobs sin red y con el repositorio montado en solo lectura. TruffleHog usa `--no-verification` y no consulta servicios con las credenciales encontradas.
- Los informes brutos viven solo en `/tmp` durante el escaneo. El artefacto persistido conserva regla, detector, ruta relativa y línea; descarta `Secret`, `Match`, `Raw`, `RawV2`, `Redacted` y contexto de texto.
- Los motores se agregaron al catálogo, controles de usuario, búsqueda, workflow de publicación y listas cerradas de imágenes, comandos y volúmenes de la política de admisión.

## Activación pendiente

El workflow `OMEGA | construir y verificar motores adicionales` publica motores desde `main` y genera artefactos `lock-gitleaks` y `lock-trufflehog`. Incorporar los dos digests de esos artefactos en `omega/extended_lock.json` y volver a publicar el backend para habilitar los controles.

La política CEL se actualizó, pero queda pendiente ejecutar `ops/omega/test-admission.sh` contra un clúster de prueba. La prueba CEL local no pudo arrancar en este entorno porque faltan `PyYAML` y `celpy`.
