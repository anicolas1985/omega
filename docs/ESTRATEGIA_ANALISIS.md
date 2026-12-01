# Estrategia de análisis de repositorios y gestión de datos

Este documento fija cómo entra el código a OMEGA, qué se guarda, por cuánto tiempo y qué sistema es la fuente de verdad. Lo que no está implementado se marca como **pendiente**.

## 1. Sistema de registro

- **DefectDojo** es el registro de hallazgos e histórico. Ahí se hace el triage, el seguimiento y las métricas.
- **OMEGA** orquesta las evaluaciones, calcula la prioridad (KEV y EPSS) y guarda la evidencia mientras sirve para verificar o regenerar un informe.
- Los tableros y listas de hallazgos de DefectDojo no se duplican en OMEGA. En OMEGA se navega desde el **Panel de Seguridad** hasta las vulnerabilidades que aparecen en él.

## 2. Cómo entra un repositorio

| Ruta | Cuándo usarla | Qué guarda OMEGA | Estado |
|---|---|---|---|
| **Descarga por commit** desde GitHub o GitLab (token de solo lectura opcional) | Default para repos alojados en esos proveedores | Repositorio, rama, SHA del commit y ZIP de la copia | Implementado |
| **CI con `git archive`** y el cliente `ops/omega/omega-ci.py` | Repos con pipeline | ZIP de los archivos versionados del commit | Implementado (ver `docs/PIPELINE_OMEGA.md`) |
| **Carga manual** de ZIP o tar.gz | Excepcional: otros proveedores o copias sin Git | ZIP y hash SHA-256 | Implementado |
| **`git clone`** | No se usa | — | Descartado por ahora |

### Por qué descarga por SHA y no `git clone`

- **Reproducible:** el SHA identifica exactamente el código evaluado.
- **Sin credenciales en disco:** un clone deja el token en `.git/config` o en la URL. La descarga usa el token solo en la petición.
- **Sin superficie extra en el Core:** no hace falta el binario de Git, hooks, submódulos ni LFS.
- **Suficiente para los motores actuales**, que analizan el snapshot y no el historial.

### Límites que hay que asumir

- Los secretos que estuvieron en commits anteriores y ya no están en el código **no se detectan**.
- Submódulos y archivos LFS no se incluyen.
- Solo GitHub y GitLab. Bitbucket y Azure DevOps quedan por la carga manual o por CI.
- Límites: 600 MiB comprimido y 2 GiB descomprimido.

### Escaneo de historial (futuro)

Si se necesita, se modela como un job aparte, en un pod sin red ni credenciales, con su propia estrategia de clone y con su propia retención. No se mezcla con el flujo de snapshot.

## 3. Retención de datos

| Dato | Retención | Quién la cambia | Estado |
|---|---|---|---|
| ZIP de fuentes (cargas y descargas git) | Días configurados en **Ajustes → Almacenamiento y retención** (default 7, rango 1 a 365) | Admin | Implementado |
| ZIP de evaluaciones activas o programaciones de copia fija | No se borran mientras estén en uso | — | Implementado |
| Limpieza automática | Cada hora desde el Core, y antes de guardar una fuente nueva | — | Implementado |
| Simulación de limpieza | Antes de borrar, muestra cuánto se liberaría | Admin | Implementado |
| Tmp huérfanos de cargas interrumpidas | Más de 1 hora | — | Implementado |
| Liberar el ZIP al generar el informe | — | — | **Pendiente** |
| Resultados crudos de motores (SBOM, SARIF) | — | — | **Pendiente** (propuesta: comprimir y vencer a N días, dejando sha256 y resumen en SQLite) |
| Evaluaciones e hallazgos en SQLite | Se conservan | — | Sin cambios |
| Informes publicados y auditoría | Inmutables, sin borrado | — | Sin cambios; **archivado pendiente** |
| Respaldos del host | Últimos 14. Incluyen `inputs/` | — | **Pendiente**: excluir `inputs/` por defecto (los ZIP git se reconstruyen desde el commit) |
| Sesiones y pendientes de OIDC | Al vencer | — | Implementado |

Los ZIP que vencen se liberan con `prune_inputs`, que nunca borra una fuente que todavía usa una evaluación en `queued`, `running`, `cancelling` o `interrupted`, ni una programación activa de copia fija.

## 4. Decisiones pendientes

- **Productos (catálogo):** hoy define el repositorio de cada evaluación, el alcance de acceso de cada usuario (`alcance.py`), el tipo de producto y engagement que envía DefectDojo, y los informes. Quitarlo requiere reemplazar esas dependencias antes.
- **Pipeline:** la pestaña "Integración CI" es donde se crean los tokens de CI por repositorio. Quitarla requiere moverlos a otro lugar antes.
- **Caché de resultados por commit:** reutilizar el resultado de un motor si el commit, el digest de la imagen y la versión de la base de vulnerabilidades no cambiaron. Pendiente de definir la clave y la invalidación.
