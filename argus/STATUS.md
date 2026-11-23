# Estado verificado ARGUS

**Repositorio:** `anicolas1985/omega`, carpeta `argus/`. No utilizar `security-platform`.

## Entregado
- API de laboratorio para observaciones manuales, guardadas en SQLite con una auditoría mínima; RBAC de laboratorio con tokens admin/viewer.
- Catálogo de los cinco casos acordados.
- Catálogo de herramientas comunitarias con **ejecución deshabilitada por defecto**.
- Argo CD Application y AppProject `argus-blue` independientes de OMEGA.
- Namespace `argus-system` con default-deny, ResourceQuota, PVC y Deployment con digest todo ceros **intencionalmente no desplegable**.
- Pruebas unitarias, validación de YAML, construcción de contenedor y smoke HTTP aprobados en PR #24.

- **Control Health automático (UC-01):** un ejecutor separado del Core (`argus-executor`, con Role limitado a `argus-exec`) lanza un Job colector con ServiceAccount de solo lectura (get/list) que evalúa 10 controles de Kubernetes por namespace autorizado. Guarda las observaciones, la evidencia con SHA-256, quién la pidió, el estado final y los cambios respecto de la ejecución anterior. La credencial es de un solo uso por ejecución, el alcance se valida contra los activos autorizados y el egreso queda limitado (Cilium) a API server, DNS y Core.
- El smoke de despliegue en Ganimede ejecuta una verificación real sobre `argus-system`, `argus-exec`, `omega-system` y `omega-exec`, y exige 40 observaciones con evidencia.

## No entregado
- SSO/OIDC, RBAC operativo por recurso/ambiente y auditoría verificable.
- Conciliación contra un inventario autoritativo externo (CMDB); Control Health solo cubre Kubernetes.
- Ejecución real y segura de OpenSCAP, Kubescape o Docker Bench.
- Conector operativo entre acme2certifier y Microsoft AD CS y emisión/renovación verificadas.
- Imagen desplegable por digest, Secret GHCR y prueba de despliegue E2E en Ganimede.
- Procedimientos de restauración probados del PVC ARGUS.

**Criterios de cierre:** issue [#25](https://github.com/anicolas1985/omega/issues/25). No presentar el registro manual como prueba de salud de controles.
