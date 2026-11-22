# OMEGA v2 | Construcción y orquestación desatendida de motores

**Estado:** diseño técnico propuesto, basado en decisiones explícitas del 22/11/2026 y lectura del código existente de `main`. **No implementado ni validado en Docker local.**

## 1. Decisión y objetivo

- Todo motor autorizado tendrá una **imagen OCI/Docker previamente construida, probada, publicada, descargada y verificada** antes de iniciar una evaluación. Ningún escaneo deberá construir imágenes ni instalar herramientas.
- El proceso de release publicará un **manifiesto inmutable del conjunto de motores** con identificadores, versiones, digests, capacidades, dependencias, entradas, salidas y límites.
- Un cambio en OMEGA no obliga a reconstruir imágenes de motores sin cambios: reutilización por digest, build paralelo y cache; la **liberación del conjunto completo** sí se valida como unidad.
- Los contenedores de herramientas se crean bajo demanda, se apagan y eliminan al finalizar. Las imágenes permanecen en caché local y los logs/resultados persisten en almacenamiento de OMEGA.
- Una vez iniciada la evaluación, la orquestación debe ser **desatendida**: planificación, concurrencia, reintentos acotados, timeouts, dependencias, omisiones justificadas, degradación parcial, normalización, correlación y creación de borradores sin interacción humana. La **aprobación/publicación de informes** continúa siendo una decisión humana de SAE.
- Separar **capacidad de seguridad** (SAST/SCA/secretos/IaC/datos...) de **motor** (Semgrep/Trivy...) y **ejecución** (una instancia de un motor para un conjunto de parámetros). Un motor cubre varias capacidades y puede ejecutarse más de una vez si hay una razón técnica; evitar duplicaciones innecesarias.
- **OpenAPI no es un motor de escaneo.** Es un contrato que OMEGA extrae/deriva del repositorio y que sirve para documentación, arquitectura y una eventual herramienta DAST; no habilitar DAST de red sin alcance y autorización específicos.

## 2. Componentes de larga vida y efímeros

| Identificador propuesto | Modalidad | Responsabilidad | Acceso a Docker / credenciales |
|---|---|---|---|
| `omega-core` | Contenedor persistente | Web/API, catálogo de productos, políticas de cobertura, planificación, estados, auditoría, correlación/priorización, borradores e informes; no ejecuta herramientas externas arbitrarias. | **Sin socket Docker**. Autenticación de usuarios; acceso a almacenamiento de metadatos y artefactos según rol. |
| `omega-runner` | Servicio persistente aislado; implementación en host o contenedor **por decidir tras validación de seguridad** | Consume trabajos autorizados, crea/monitorea/detiene contenedores efímeros, guarda stdout/stderr y metadatos, controla límites. | Único componente autorizado para controlar un daemon de Docker dedicado/rootless si es viable. Sin exposición de API Docker al navegador/red. |
| `omega-tool-cdxgen` | Efímero | SBOM y CBOM. Una sola ejecución combinada cuando sea viable; fallback separado si falla. | Repositorio RO, directorio de salida RW, caché controlada. |
| `omega-tool-trivy` | Efímero por tarea | `fs` para secretos + misconfiguration; `sbom` para SCA **después del SBOM**. | Repositorio/SBOM RO, base Trivy RO en escaneo, salida RW. |
| `omega-tool-grype` | Efímero | SCA sobre repo; sin depender del SBOM unificado de cdxgen en la configuración actual. | Repositorio RO, base Grype RO, salida RW. |
| `omega-tool-osv` | Efímero | SCA con base offline según ecosistemas presentes. | Repositorio RO, base OSV RO, salida RW. |
| `omega-tool-semgrep` | Efímero por tarea | SAST y reglas de datos sensibles; mismo motor/imagen, invocaciones diferenciadas o combinadas solo si mantienen equivalencia de resultados. | Repositorio RO, reglas validadas, salida SARIF RW; sin telemetría. |
| `omega-tool-checkov` | Efímero | Evaluación IaC sobre frameworks detectados, incluidos OpenAPI cuando existan artefactos aplicables. | Repositorio RO, salida SARIF RW. |
| `omega-tool-bearer` | Efímero por tarea | `bearer` y luego `bearer-dataflow`, **secuenciales** por dependencia/caché actual. | Repositorio RO, caché de la ejecución controlada, salida RW. |
| `omega-tool-presidio` | Efímero | Indicios de PII en archivos locales; cobertura parcial según idioma/formato. | Repositorio RO, salida saneada RW, sin salida externa. |
| `omega-tool-scorecard` | Efímero | Checks locales de prácticas del repositorio. | Repositorio RO, salida RW. No atribuirle comprobación de políticas remotas que no examina. |
| `omega-tool-zizmor` | Efímero | Análisis de workflows GitHub Actions; omitir justificadamente si no hay workflows aplicables. | Repositorio RO, salida SARIF RW. |
| `omega-tool-guarddog` | Efímero | Código potencialmente malicioso en ecosistemas soportados. | Repositorio RO, salida RW. |
| `omega-tool-node-lock` | Efímero y condicional | Generación de `package-lock.json` faltantes, **solo en copia de trabajo** y sin ejecutar scripts. | Copia de trabajo RW aislada; controlar red y scripts. |
| Actualización de bases | Tarea periódica aislada que puede reutilizar las imágenes respectivas | Actualiza, valida y publica snapshots de Trivy, Grype y OSV **antes de su consumo**. | Red según repositorio del fabricante; snapshot de base separada de las bases RO usadas por escaneos. |
| Módulo DefectDojo | Función de integración del Core, con ejecución/credencial separada de motores | Envía TODOS los hallazgos según política automática/supervisada, independientemente de la aprobación de informes. | Único módulo con token de DefectDojo; logs con sanitización. |

**Privado OSS**: hoy existe puente externo opt-in, no un motor instalado automáticamente. No incluirlo como motor predeterminado hasta verificar licencia/CLI, egress, política de datos y integración.

## 3. Grafo de dependencias (orden correcto)

**Contrato formal y casos de prueba:** [OMEGA_V2_PLANIFICADOR_DAG.md](OMEGA_V2_PLANIFICADOR_DAG.md). Distinción obligatoria: dependencia de artefacto válido vs secuencia/lock por recurso compartido vs aplicabilidad. El criterio actual de `peso` no reemplaza dependencias explícitas.

No ejecutar todo estrictamente en serie: ejecutar tareas **en paralelo cuando no exista dependencia de datos**.

```text
RELEASE (antes de cualquier escaneo)
  Build + tests por motor -> conjunto de imágenes y digests -> publicación GHCR
    -> descarga/preparación Docker local -> verificación de manifiesto -> habilitación

PREPARACIÓN DE EVALUACIÓN
  SAE inicia o planifica escaneo
   -> crear ID inmutable y registro de estado
   -> preflight (imágenes locales, recursos, bases, permisos, salida disponible)
   -> recuperar versión del repo/commit y copiar a workspace aislado
   -> inventario de lenguajes, frameworks, manifiestos, OpenAPI y tecnologías
   -> determinar capacidades APLICABLES y construir DAG
   -> si aplica: generar lockfile faltante en copia, con límites

ANÁLISIS (paralelismo acotado)
  ├─ cdxgen [SBOM + CBOM] ──> validar SBOM ──> trivy sbom [SCA]
  │                          └─ si falla: fallback cdxgen SBOM/CBOM por separado;
  │                             trivy sbom solo si existe SBOM válido
  ├─ grype [SCA]
  ├─ osv [SCA offline]
  ├─ trivy fs [secretos + IaC, evitando repetir lectura si una invocación basta]
  ├─ semgrep [SAST, paquetes según lenguaje]
  ├─ semgrep [reglas de datos] + presidio [indicios de PII]
  ├─ checkov [IaC de frameworks detectados]
  ├─ bearer [flujo] ────────> bearer-dataflow [secuencial, no paralelo]
  ├─ scorecard [checks locales]
  ├─ zizmor [solo si hay workflows aplicables]
  └─ guarddog [solo si el ecosistema es soportado]

POSTPROCESAMIENTO (cuando terminaron todas las ramas, exitosas o no)
  validar y guardar salida + cobertura por capacidad/estado/motivo
   -> normalizar/limpiar/relativizar evidencias
   -> correlación/deduplicación/priorización y análisis de arquitectura
   -> generar hallazgos, SBOM/CBOM, OpenAPI, diagramas y tres borradores
   -> DefectDojo automático o supervisado (INDEPENDIENTE de aprobación SAE)
   -> SAE revisa/valida/aprueba y publica versiones inmutables de los informes
```

**Particularidades verificadas en `escaner/pipeline.py` y `escaner/carriles.py`:**
- `trivy-sca` depende de salida SBOM de `cdxgen`; contempla fallback de cdxgen combinado a separado.
- `bearer-dataflow` se agenda después de `bearer` para no colisionar en los archivos de reglas/caché.
- Grype y OSV ejecutan sus propios análisis sobre repositorio y no dependen del SBOM producido por cdxgen en el diseño actual.
- `npm-lock` puede ser preparación condicional previa al análisis.
- OpenAPI se genera con lógica propia a partir de endpoints; actualmente el contrato se usa para visualización y como insumo futuro para ARGUS/DAST, no como herramienta de escaneo independiente.

## 4. Estados, autonomía y fallos de ejecución

### Máquina de estados por evaluación
`queued -> preparing -> running -> normalizing -> drafts_ready -> completed`, más `completed_partial`, `failed` y `cancelled`. **Publicación SAE** y **envío DD**: estados independientes ligados a la misma evaluación. Persistir transiciones.

### Máquina de estados por tarea/motor
`pending -> ready -> running -> succeeded|partial|failed|timeout|skipped|blocked`. Registrar motivo específico de skip/block; una tarea dependiente puede quedar bloqueada sin impedir otras tareas.

- Ante fallo del contenedor: retener logs/metadata, máximo de reintentos configurado solo en fallos transitorios; nunca bucle infinito. La caída de un motor independiente produce **cobertura parcial**, no una conclusión de seguridad.
- Ante reinicio de Docker/Core/Runner durante una corrida **PoC**: marcarla `interrupted/failed`, preservar los resultados y logs ya capturados, eliminar recursos huérfanos cuando sea posible y permitir una **nueva fotografía completa**. No exigir reanudación exacta ni gestión histórica de tareas para la primera versión. Prohibido asumir que `--rm` conserva logs.
- Timeout/cancelación: solicitar detención, asegurar cleanup de contenedores y archivos temporales, preservar eventos y salida parcial utilizable.
- Reintentos DD separados y con control de duplicados según identidad de evaluación, sin reimportar indiscriminadamente.
- Fallo en preflight que hace imposible ejecutar la evaluación: terminar como fallo explícito; no iniciar un escaneo ciego ni solicitar interacción durante la corrida.
- Limitar **una evaluación activa a la vez inicialmente** si así lo requieren los recursos actuales y permitir paralelismo acotado de motores. Optimizar tras medir, no presuponer que más procesos es mejor.

## 5. Trazabilidad y retención

Antes de eliminar cada contenedor, el Runner captura y persiste:
- `evaluation_id`, `task_id`, producto/componente/repo, rama/commit y SHA del archivo recibido cuando aplique.
- Motor, versión, **digest de imagen**, contrato/versión, regla/paquete/configuración, capacidades solicitadas.
- Comando normalizado **sin secretos**, configuraciones relevantes no sensibles, checksum de entradas/salidas, versionado de bases de inteligencia.
- Horarios UTC de inicio y fin, duración, estado, exit code, timeout, reintento, métricas CPU/RAM/disco cuando estén disponibles.
- stdout/stderr **saneados** con controles de tamaño, acceso y retención; motivo de error/omisión.
- Salida bruta si es necesario para reproducibilidad, salida normalizada, resumen de cobertura, alertas de interpretación.
- Estados de DefectDojo y aprobación/publicación de informes vinculados a la evaluación, pero no confundidos con resultado de escaneo.

Persistencia mínima: manifiesto de fotografía por `evaluation_id`, logs/eventos JSONL por tarea, directorio de evidencias `evaluation_id/task_id`, versiones de bases, reglas e imágenes y reportes aprobados inmutables con hash. No se requiere base transaccional de histórico de trabajos ni recuperación automática fina en PoC; sí una escritura segura de los artefactos y un registro consistente del estado final o interrumpido. No guardar tokens, passwords o datos sensibles detectados en logs.

## 6. Seguridad de ejecución (diseño pendiente de validación en máquina local)

- **Nunca montar socket Docker en `omega-core` ni aceptar comandos de usuario como `docker run`/flags arbitrarios.**
- `omega-runner` debe ser el **único ejecutor** con permiso para crear contenedores, preferentemente mediante daemon/contexto Docker dedicado y rootless si los requisitos de recursos/aislamiento lo permiten. Forma de empaquetado: servicio de host frente a contenedor controlador es una decisión de implementación condicionada a pruebas; un contenedor con socket Docker implica un límite de confianza delicado.
- Permitir únicamente **imágenes autorizadas por digest** y recetas de invocación predefinidas. Manifiestos y versiones deben validarse antes de habilitarse.
- Repositorios montados RO en contenedores de análisis; scratch/output dedicados RW; caches/bases RO durante scans; actualizador de bases separado. Sin mounts de credenciales del Core.
- Usuario no root, rootfs RO, `cap_drop=ALL`, `no-new-privileges`, seccomp por defecto, límites CPU/RAM/PIDs/tiempo/output y red `none` como baseline, excepciones de egress por motor justificadas. Comprobar restricciones rootless y soporte de cgroups local.
- No instalar scripts del repositorio analizado: la preparación Node debe usar flags sin scripts y ejecutarse en copia desechable, con red restringida y sin secretos.
- Token Git solo para etapa de descarga; token DD solo para integración DD. No entregar credenciales a motores; sanear output incluso si el motor imprime contenido confidencial.
- Restringir UI/administración hasta contar con autenticación/roles/auditoría apropiados.

**Referencias oficiales:** [Docker Engine security](https://docs.docker.com/engine/security/); [Rootless mode](https://docs.docker.com/engine/security/rootless/); [docker run](https://docs.docker.com/reference/cli/docker/container/run); [Docker Buildx Bake](https://docs.docker.com/reference/cli/docker/buildx/bake/).

## 7. Build, release y adopción por etapas

- Convertir `Dockerfile` monolítico en targets/archivos por motor que compartan capas cuando convenga. Buildx Bake o matriz GitHub Actions son alternativas para construir en paralelo y reutilizar cache, con manifest digests.
- Los motores pueden evolucionar independientemente; sin embargo, el conjunto **release OMEGA v2** solo se habilita si las imágenes referidas existen, están verificadas y cumplen sus contratos y pruebas de humo. Capacidad no disponible = gap de cobertura explícito.
- En Docker local, `docker compose` levanta únicamente los componentes persistentes. Herramientas arrancan por el Runner **solo cuando hay tareas**.
- Antes de empezar a migrar: baseline reproducible con escaneo de prueba, duración por carril, recursos, resultados normalizados, bases y retención. Comparar motor viejo vs nuevo en el mismo commit sin inventar mejoras de rendimiento.
- Orden de refactor aconsejado: (1) contratos + estados/auditoría, (2) Runner con uno o dos motores testigo, (3) bases y aislamiento, (4) resto de motores por dependencias, (5) pruebas de equivalencia, (6) ajuste de límites/rendimiento.
- El destino futuro EKS + Argo CD podrá sustituir la capa de ejecución Docker por Kubernetes Jobs; el contrato de motor/evaluación debe permanecer estable.

## 8. Criterios de aceptación mínimos

- `OMEGA_SCAN_UNATTENDED`: tras lanzamiento, la evaluación finaliza de modo determinista con resultado completo, parcial o fallido; no requiere acciones manuales durante la corrida.
- `PREBUILT_ONLY`: sin build/pull ni instalación durante escaneo; preflight verifica imágenes por digest y datasets listos.
- `ORDER_CORRECT`: Trivy SCA espera SBOM; Bearer Dataflow espera Bearer; demás ramas paralelizables solo cuando sea seguro.
- `TRACE_COMPLETE`: cada ejecución tiene IDs, imagen/digest, timestamps, exit code, estado/razón, logs saneados y resultados correlacionados.
- `ISOLATION`: los motores no tienen socket Docker, no root, montajes mínimos y ninguna credencial de clonación/DD.
- `FAILURE_CONTAINMENT`: falla aislada no impide otras ramas; cobertura e informe reflejan exactamente lo ejecutado.
- `DEPENDENCY_TYPES`: distinguir insumo validado (SBOM de cdxgen para Trivy), exclusividad de caché (Bearer/Dataflow), aplicabilidad y disponibilidad de bases. No activar un consumidor de artefacto faltante ni bloquear ramas independientes.
- `SNAPSHOT_TIME`: evidencia, intelligence y fecha son parte inseparable de cada fotografía; un zero-day o cambio de fuente posterior requiere nueva evaluación y no reescritura de la anterior.
- `INTERRUPT_SIMPLE`: una corrida interrumpida queda marcada y se puede repetir; reanudación automática exacta queda fuera del alcance inicial.
- `VERSION_PRESERVED`: una evaluación usa un único manifiesto de motores fijado al comenzar; cambios posteriores no alteran resultados históricos.
- `EQUIVALENCE_TEST`: comparar herramientas del diseño actual vs modular antes de reemplazar producción.
