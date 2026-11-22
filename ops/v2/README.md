# OMEGA v2: primera ejecución modular sobre k3d

Estado: **PoC técnica**, todavía **no promovida** al Deployment existente.
El clúster `security-lab` tiene 8 CPU, 22 GiB RAM y 25 GiB libres después de la limpieza; verificar nuevamente el espacio antes de cualquier ejecución.

## Implementación

- `escaner/runner_k8s_v2.py`: ejecuta tareas permitidas por Kubernetes Jobs, imágenes GHCR fijadas por digest, sin acceso al socket Docker. Validación básica de salidas, evidencia SHA-256 y estados explícitos.
- `escaner/cli_k8s_v2.py`: planificador DAG en un worker independiente para cdxgen → Trivy SCA y Semgrep paralelo, con artefactos en `omega-datos/evaluaciones/<id>`.
- `motores/{cdxgen,semgrep,trivy,worker}`: cuatro imágenes separadas y candidatas, construidas por GitHub Actions; las herramientas no se instalan durante el escaneo.
- `ops/v2/worker-rbac.yaml`: ServiceAccount con autorización **solo en namespace** para crear/consultar Jobs y listar Pods.
- `ops/v2/probar-worker.sh`: entrada opcional a Kubernetes, exige artefacto firmado operacionalmente por CI (digests SHA-256 verificados) y 8 GiB libres, **sin modificar** la aplicación Argo CD de OMEGA 1.5.6.

## Antes de ejecutar en Ganimede

1. Confirmar que el workflow `Motores OMEGA v2 (PoC)` publicó correctamente las **cuatro imágenes**. Si falló, **no ejecutar** el script de prueba.
2. En la ejecución de GitHub Actions, descargar el artifact `imagenes-v2-<commit>` y extraer `imagenes-v2.json` y `worker-image.txt` juntos en una carpeta privada. No modificar los digests.
3. Obtener un checkout autenticado de la rama `feature/omega-v2-e2e-k8s`. Desde la raíz del checkout, usar:

```bash
bash ops/v2/probar-worker.sh /ruta/a/carpeta/de/artifact
kubectl -n omega-poc get jobs,pods
```

El script crea `ServiceAccount` y `Role` acotados, una `ConfigMap` con los digests y **un solo** Job controlador que lanza cdxgen y Semgrep como Jobs. Si hay base Trivy offline, lanza Trivy SCA al terminar un SBOM válido. La primera prueba incluye exclusivamente el repositorio sintético `prueba/repo-demo`, copiado desde la imagen del worker al PVC si no existía. No recibe tokens de GitHub, DefectDojo ni del usuario.

**No se debe sincronizar la rama de desarrollo con Argo CD ni cambiar el `targetRevision` actual.** OMEGA 1.5.6 permanece intacto. Tampoco se habilita ningún endpoint público.

## Evidencia y límites

- En `/datos/evaluaciones/<id>/`: `eventos.jsonl`, `resumen.json`, archivos de motor, SHA-256 y estado de Jobs. Desde el Pod existente se puede inspeccionar `/datos`, sin transferir credenciales.
- El JSON de resultados es validado **solo en estructura mínima**. No acredita cobertura ni equivalencia funcional con los análisis actuales.
- Las reglas Semgrep incluidas son **dos reglas PoC**; no son el catálogo de reglas de la versión anterior.
- Sin base Trivy, ese carril debe quedar **blocked**, no «sin vulnerabilidades».
- Es un prototipo que todavía no reemplaza el pipeline de herramientas, los informes, la UI, el catálogo SAE, SSO/RBAC de usuarios, DefectDojo ni las demás capacidades.
- Las imágenes se fijan por digest para la ejecución, pero los Dockerfiles base todavía usan versiones etiquetadas; hay que fijar también las imágenes padre por digest para builds plenamente reproducibles.
- La cuenta del worker tiene permiso para crear Jobs. Kubernetes RBAC no inspecciona la especificación de los Jobs creados: hacen falta políticas de admisión para impedir abuso si el worker se compromete. **No habilitar en producción** sin reforzar ese control.
- Las salidas de código analizado pueden contener secretos. Los logs crudos no se guardan automáticamente en la evidencia; los artefactos siguen requiriendo control de acceso y retención.
- El PVC local-path está en el mismo disco de Ganimede, sin recuperación ante recreación del clúster. Respaldos/restauración pendientes.
- Los Jobs quedan con TTL de 1 hora después de terminar; el worker queda con TTL de 24 horas. Su inspección debe realizarse antes de esa ventana.
- No se evaluó integración con el almacenamiento/historial de OMEGA 1.5.6, ni impacto de concurrencia sobre sus procesos.

## Hitos pendientes

Implementar perfiles completos de motores y normalizadores, equivalencia v1/v2, integración del Core con el worker (sin permisos de Jobs en la UI), políticas de admisión, modelo institucional, reportes SAE, identidad y autorización, DefectDojo, promoción GitOps controlada y respaldo/restauración.
