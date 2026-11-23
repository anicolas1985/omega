# Estado verificado ARGUS

**Repositorio:** `anicolas1985/omega`, carpeta `argus/`. No utilizar `security-platform`.

## Entregado
- API de laboratorio para observaciones manuales, guardadas en SQLite con una auditoría mínima; RBAC de laboratorio con tokens admin/viewer.
- Catálogo de los cinco casos acordados.
- Catálogo de herramientas comunitarias con **ejecución deshabilitada por defecto**.
- Argo CD Application y AppProject `argus-blue` independientes de OMEGA.
- Namespace `argus-system` con default-deny, ResourceQuota, PVC y Deployment con digest todo ceros **intencionalmente no desplegable**.
- Pruebas unitarias, validación de YAML, construcción de contenedor y smoke HTTP aprobados en PR #24.

## No entregado
- SSO/OIDC, RBAC operativo por recurso/ambiente y auditoría verificable.
- Consultas reales de Control Health y conciliación contra inventarios autoritativos.
- Ejecución real y segura de OpenSCAP, Kubescape o Docker Bench.
- Conector operativo entre acme2certifier y Microsoft AD CS y emisión/renovación verificadas.
- Imagen desplegable por digest, Secret GHCR y prueba de despliegue E2E en Ganimede.
- Procedimientos de restauración probados del PVC ARGUS.

**Criterios de cierre:** issue [#25](https://github.com/anicolas1985/omega/issues/25). No presentar el registro manual como prueba de salud de controles.
