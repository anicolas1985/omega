# OMEGA v2 · Validación de recuperación

El backup histórico de `omega-datos` fue generado antes de retirar el runtime legacy. Un hash válido del tar.gz no demuestra una restauración. Esta PoC añade una prueba de extracción en un directorio aislado del host Ganimede, controlando espacio libre disponible, archivos especiales y tamaño de cada archivo, hashes SHA-256 de una muestra determinista y `PRAGMA integrity_check` de bases SQLite detectadas.

La prueba está en `ops/v2/probar-restauracion.sh` y se ejecuta mediante el workflow independiente `omega-v2-restore-test.yml` (manual o cambio en `ops/v2/restore-request.txt`). No se ejecuta en cada deploy ni toca el PVC histórico. El proceso falla sin extraer si no hay espacio para el total declarado en el tar más una reserva de 2 GiB.

**Límites:** una restauración de laboratorio no acredita RTO, RPO ni continuidad ante pérdida física completa de Ganimede. La recuperación de la base v2 y de `local-path` requiere un backup independiente consistente. No confundir el backup histórico de `omega-datos` con un respaldo periódico de las nuevas evaluaciones.
