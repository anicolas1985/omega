# OMEGA v2 · Validación de recuperación

El backup histórico de `omega-datos` fue generado antes de retirar el runtime legacy. Un hash válido del tar.gz no demuestra una restauración. Esta PoC añade una prueba de extracción en un directorio aislado del host Ganimede, controlando espacio libre disponible, archivos especiales y tamaño de cada archivo, hashes SHA-256 de una muestra determinista y `PRAGMA integrity_check` de bases SQLite detectadas.

La prueba está en `ops/v2/probar-restauracion.sh` y se ejecuta mediante el workflow independiente `omega-v2-restore-test.yml` (manual o cambio en `ops/v2/restore-request.txt`). No se ejecuta en cada deploy ni toca el PVC histórico. El proceso falla sin extraer si no hay espacio para el total declarado en el tar más una reserva de 2 GiB.

**Límites:** una restauración de laboratorio no acredita RTO, RPO ni continuidad ante pérdida física completa de Ganimede. La recuperación de la base v2 y de `local-path` requiere un backup independiente consistente. No confundir el backup histórico de `omega-datos` con un respaldo periódico de las nuevas evaluaciones.

## Estado actual de OMEGA v2: respaldo y recuperación

### Respaldo periódico

El workflow `omega-v2-respaldo.yml` corre todos los días y cuando cambian el módulo o el script, sobre el runner de Ganimede.

- **Origen:** el Core genera una copia consistente con la API de backup de SQLite, válida con escrituras en curso. Incluye base, resultados, entradas y un `MANIFIESTO.json` con la huella SHA-256 de cada archivo.
- **Destino:** `~/.local/share/omega-backups/v2/omega-v2-<fecha>.tar.gz` y su `.sha256`, con permisos privados. Se conservan los últimos 14.
- **Verificación en cada corrida:** se restaura en un directorio temporal y se comprueba:
  - `PRAGMA integrity_check`;
  - huellas de todos los archivos;
  - huellas de las versiones de informes congeladas;
  - presencia de todos los artefactos registrados;
  - conteos de evaluaciones, usuarios, informes y auditoría.

### Procedimiento ante falla de nodo o pérdida de `local-path`

`local-path` guarda el PVC `omega-v2-state` en el disco del nodo k3d. Si el nodo o su disco se pierden, el PVC se pierde con él.

1. Recrear el clúster o el nodo y volver a desplegar OMEGA v2 con el pipeline: `Run workflow` en *OMEGA v2 clean break*. Se crea un PVC vacío y el Core arranca.
2. Apagar el Worker para que no tome trabajo: `kubectl --context k3d-security-lab -n omega-system scale deploy/omega-v2-worker --replicas=0`.
3. Elegir el último respaldo verificado y comprobarlo: `cd ~/.local/share/omega-backups/v2 && sha256sum -c omega-v2-<fecha>.tar.gz.sha256`.
4. Restaurarlo en el PVC, con el Core sin uso. Primero se borran los archivos WAL de la base vacía para que no se mezclen con la restaurada. El Core corre con raíz de solo lectura, pero `/datos` es escribible:

   ```bash
   kubectl --context k3d-security-lab -n omega-system exec -i deploy/omega-v2-core -- \
     python3 -c 'import pathlib,sys,tarfile; [pathlib.Path("/datos/omega-v2.sqlite3"+x).unlink(missing_ok=True) for x in ("-wal","-shm")]; tarfile.open(fileobj=sys.stdin.buffer, mode="r|gz").extractall("/datos", filter="data")' \
     < ~/.local/share/omega-backups/v2/omega-v2-<fecha>.tar.gz
   kubectl --context k3d-security-lab -n omega-system rollout restart deploy/omega-v2-core
   ```

5. Volver a levantar el Worker (`--replicas=1`) y correr el workflow de respaldo para dejar un punto nuevo verificado.

**Límites:** los respaldos viven en el mismo host Ganimede. Ante pérdida física del equipo hay que copiarlos fuera, por ejemplo a almacenamiento externo cifrado. RPO máximo: 24 horas. El RTO no está medido.

### Cuotas y carga

- `omega-exec` (`omega-exec-budget`) y `omega-system` (`omega-system-budget`) tienen ResourceQuota.
- La prueba `omega-v2-carga.yml` lanza N evaluaciones simultáneas y mide el pico de Pods, CPU y memoria (metrics-server), el disco del nodo, el uso de cuota y los recursos residuales.
