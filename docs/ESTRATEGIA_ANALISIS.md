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
- Límites: 600 MiB comprimido y 2 GiB descomprimido (hasta 10 000 archivos). La pantalla «Nueva evaluación» muestra el máximo. Un archivo que lo supera se descarta al elegirlo y no se puede continuar hasta elegir uno de 600 MiB o menos; el servidor aplica el mismo límite aunque la interfaz no lo haga. La descarga desde GitHub o GitLab se escribe en disco por bloques y se corta al superarlo, sin acumular el repositorio en memoria.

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
| Respaldos del host | Últimos 4 (`OMEGA_BACKUP_KEEP`). Incluyen `inputs/` | — | **Pendiente**: excluir `inputs/` por defecto (los ZIP git se reconstruyen desde el commit) |
| Sesiones y pendientes de OIDC | Al vencer | — | Implementado |

Los ZIP que vencen se liberan con `prune_inputs`, que nunca borra una fuente que todavía usa una evaluación en `queued`, `running`, `cancelling` o `interrupted`, ni una programación activa de copia fija.

## 4. Decisiones pendientes

- **Productos (catálogo):** hoy define el repositorio de cada evaluación, el alcance de acceso de cada usuario (`alcance.py`), el tipo de producto y engagement que envía DefectDojo, y los informes. Quitarlo requiere reemplazar esas dependencias antes.
- **Pipeline:** la pestaña "Integración CI" es donde se crean los tokens de CI por repositorio. Quitarla requiere moverlos a otro lugar antes.
- **Caché de resultados por commit:** reutilizar el resultado de un motor si el commit, el digest de la imagen y la versión de la base de vulnerabilidades no cambiaron. Pendiente de definir la clave y la invalidación.

## 5. Higiene del nodo (disco y expulsiones)

Medido el 1 de diciembre de 2026 en `${KUBE_CONTEXT:-$(kubectl config current-context)}-server-0` (el entorno de despliegue):

- **Disco del host:** 79 GiB, con 83 % usado en el peor momento. Los volúmenes Docker del nodo ocupan unos 11 GiB; hay un volumen `omega_omega-datos` sin enlaces que es el respaldo histórico y **no se borra** (ver `docs/DECISIONES_V2.md`).
- **Kubelet:** GC de imágenes en 85 % alto y 80 % bajo (defaults). Expulsión por `imagefs` y `nodefs` al 5 % libre.
- **Expulsiones observadas:** el Core, el Worker, `defectdojo-valkey`, `postgres-0` y `argocd-redis` fueron expulsados por `ephemeral-storage` durante el smoke test, cuando el disco bajó en ráfaga. Los pods sin `ephemeral-storage` declarado (`request is 0`) son los primeros en la lista.
- **Imágenes de motores:** se borraron a mano con `crictl rmi --prune` el 1 de diciembre (8 GiB). Cada smoke test las vuelve a bajar, y eso genera la ráfaga de disco.

**Cambios ya aplicados:**
- Core y Worker declaran `ephemeral-storage` (request 256 Mi, límite 1 Gi), en PR 183, mergeado en `f7870df`.
- Paralelismo de motores por evaluación de 3 a 2, en PR 184. Luego volvió a 3 (`OMEGA_WORKER_MAX_MOTORES` en el Deployment del Worker).
- `argocd-repo-server` tiene `ephemeral-storage` request 256 Mi, en `ops/argocd/argocd-repo-server-ephemeral.yaml`, aplicado por `ops/argocd/instalar-argocd.sh` (PR 187).

**Pendiente:**
1. **Umbrales de GC de imágenes del kubelet** en 90 % alto y 85 % bajo, para que las imágenes de motores queden en caché entre smoke tests. Requiere `/etc/rancher/k3s/config.yaml` dentro del contenedor del nodo y reiniciarlo (corte de unos minutos de todo el clúster). Hoy no existe ese archivo.
2. **`ephemeral-storage` en Argo CD y DefectDojo**, que vienen de charts externos. Lo mismo para `argocd-redis`, `argocd-dex-server`, `argocd-applicationset-controller` y `defectdojo-valkey`/`postgres`.
3. **Más capacidad de disco.** Es la solución de fondo: el grupo de volúmenes `ubuntu-vg` no tiene espacio libre, así que hace falta un disco nuevo o mover datos.
4. **Limpieza de pods terminados** (`Evicted`, `Error`) en `argocd` y `defectdojo`. En `omega-system` y `omega-exec` ya la hace el CronJob de `omega-hygiene`.

## 6. Pendientes y estado real (higiene)

Esto es lo que quedó a medias o fuera del repo. No se considera terminado hasta que se cierre cada punto.

- **Catálogo (Productos):** sale del menú, pero el código sigue. Controla el alcance de acceso por producto (`omega/alcance.py`), las programaciones, las variantes y la arquitectura. Falta la segunda etapa: quitarlo del código con un mecanismo de acceso que no dependa del catálogo.
- **Pipeline:** la pestaña «Integración CI» crea los tokens de CI por repositorio del catálogo. Falta mover esos tokens antes de quitar la sección.
- **Pods viejos en el clúster:** `Error` y `Evicted` de despliegues anteriores, en `argocd` y `defectdojo`. Se borran con `kubectl get pods -A --field-selector=status.phase=Failed` y luego `delete`. En `omega-system` y `omega-exec` los borra el CronJob de `omega-hygiene` cada 30 minutos.
- **Parche de Argo CD:** `ops/argocd/argocd-repo-server-ephemeral.yaml`, aplicado en `ops/argocd/instalar-argocd.sh`.
- **Límite de disco:** el umbral de expulsión (5 % libre) se alcanza en ráfagas durante el smoke test. Falta más capacidad de disco o reducir el consumo de imágenes.
- **Imágenes propias de motores (migración a oficiales):** Trivy (#506), Semgrep y cdxgen (#509) ya usan imágenes oficiales fijadas por digest (`omega/engines.py`, `omega/engine_lock.json`). Pendiente tras desplegar: retirar el soporte legado de `omega-v2-trivy-offline` (`TRIVY_PATTERN`, `motores/trivy/Dockerfile.offline`, reglas de admisión). Siguen propias, por diseño: `omega-backend` (código, OPA y age con checksum), `omega-v2-opengrep` (no hay imagen oficial), `omega-v2-dast` y los motores adicionales (adaptadores `run.py` / `correr.py`). Mover esos adaptadores al backend para usar las imágenes oficiales de cada herramienta es un cambio de diseño aparte.
- **Primer despliegue de Semgrep/cdxgen oficiales:** correr a mano los workflows «omega · prueba: Semgrep oficial…», «omega · prueba: cdxgen oficial» y «omega · prueba: Trivy oficial con bases offline», y una evaluación completa en `desa` (no se probó la ejecución en un Job real). El backend nuevo (que lleva las reglas de Semgrep) debe estar desplegado antes que el lock nuevo. La imagen de Semgrep solo está en Docker Hub: vigilar el límite de descargas y, si hace falta, espejarla.

