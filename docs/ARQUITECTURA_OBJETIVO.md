# Arquitectura objetivo de OMEGA

Este documento fija el diseño al que apunta OMEGA y el estado real de cada cambio. Complementa a `docs/ESTRATEGIA_ANALISIS.md`, que cubre los datos y la retención.

## Requisitos

- Uso interno de SAE: decenas de repositorios y algunas evaluaciones por día, con disponibilidad en horario hábil.
- Aislamiento fuerte de código no confiable: los motores no tienen red, secretos ni token de Kubernetes.
- Trazabilidad y aprobación de informes: inmutabilidad y control de cuatro ojos.

## Componentes (se mantienen)

- **Core (HTTP + SQLite WAL):** API, interfaz, programaciones, informes. Un solo proceso y una réplica, con el estado en un PVC local.
- **Worker:** toma evaluaciones de la cola y ejecuta los motores como Jobs aislados, cada uno con su PVC. No tiene permisos sobre los datos del Core.
- **Motores:** imágenes fijadas por digest, sin red ni secretos.
- **DefectDojo:** registro de hallazgos e histórico. OMEGA envía, no duplica tableros.

## Cambios objetivo, en orden de prioridad

| # | Cambio | Por qué | Estado |
|---|--------|---------|--------|
| 1 | `ephemeral-storage` declarado en todos los pods del repo (OMEGA, Argo CD y DefectDojo) | El kubelet expulsa primero a los pods sin declaración | Hecho en repo: Core, Worker (PR 183), DefectDojo DB. Argo CD: parche en `ops/argocd/` (PR 187). |
| 2 | Más capacidad de disco en el nodo | Las imágenes de motores y los PVC comparten disco con el sistema | Pendiente (requiere infraestructura) |
| 3 | Umbrales de GC de imágenes del kubelet en 90 % y 85 % | Evita volver a bajar imágenes en cada evaluación | Pendiente (requiere reinicio del nodo) |
| 4 | Paralelismo de motores acotado por evaluación | Reduce la ráfaga de disco | Hecho (PR 184). Hoy el Worker usa 3 (`OMEGA_WORKER_MAX_MOTORES`) |
| 5 | Despliegue con compuerta: mergear solo con CI verde | Evita producción con código no validado | Hecho según `ops/desa/README.md`: `main` exige PR desde `desa` y los checks `probar` y `origen-desa` |
| 6 | Separar el smoke test de la aprobación del despliegue | Una falla de infraestructura no debe verse como falla de código | Pendiente |
| 7 | Logs que sobrevivan a los reinicios y métricas básicas (cola, fallas, disco) | Hoy el diagnóstico es manual y los eventos duran una hora | Pendiente |
| 8 | Retención completa: resultados comprimidos, vencimiento y compactación de la base | Evita que el disco se llene a mediano plazo | Parcial: retención de fuentes (PR 179). Compresión, vencimiento de resultados y compactación pendientes |
| 9 | Segunda etapa del catálogo: decidir el modelo de acceso y quitarlo | El catálogo está acoplado a alcance, programaciones y variantes | Pendiente (Productos ya no está en el menú) |
| 10 | Pipeline: mover los tokens de CI antes de quitar la pestaña | Hoy los tokens viven en esa pestaña | Pendiente |
| 11 | Aprobación de informes con control de cuatro ojos dentro de OMEGA | Requisito de trazabilidad; el circuito anterior se retiró y DefectDojo no lo cubre (decisión del 19/12/2026) | Implementado en `desa` ([identidad y aprobaciones](IDENTIDAD_Y_APROBACIONES.md#aprobación-de-informes-con-cuatro-ojos)) |

## Crecimiento

- **Si el uso pasa de unos pocos equipos o aparece un segundo sitio:** migrar el estado a PostgreSQL con réplica, y las fuentes y resultados a almacenamiento de objetos.
- **Si el Core se vuelve cuello de botella:** separar la API de lectura de la de escritura.
- **Si crece el número de motores:** un planificador con cuotas por evaluación en vez de paralelismo fijo.

## Riesgos conocidos

- Un solo nodo y un solo disco: sin HA, y cualquier falla de disco corta el servicio.
- Archivos grandes (`api.py`, `esquemas_api.py`, `web/app.js`): difíciles de mantener y de probar. `/v2` ya solo redirige a `/v3`.
- Las pruebas de interfaz son frágiles y no reemplazan una prueba de integración contra un clúster real.
