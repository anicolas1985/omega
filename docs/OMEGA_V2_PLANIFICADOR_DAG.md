# OMEGA v2 | Contrato del planificador de dependencias y ejecución desatendida

**Estado:** especificación técnica propuesta (PoC Docker como entorno inicial). Acordado en conversación: imágenes de motores preparadas en build/release; arranque/parada bajo demanda; ejecución sin intervención luego del lanzamiento; salida y logs por motor; cobertura y limitaciones explícitas; cada evaluación es una **fotografía fechada**, no un nivel de seguridad permanente. **No implementado.**

**Evidencia de baseline:** rama `main` de `anicolas1985/omega`, revisados `escaner/pipeline.py`, `escaner/carriles.py`, `escaner/ejecucion.py`, `escaner/procesamiento.py`, `escaner/deteccion.py`. Las precedencias que siguen distinguen el comportamiento observado del nuevo contrato propuesto.

## 1. Qué controla el planificador

La unidad de trabajo es una **tarea** `task_id`, no una imagen y no una capacidad. Cada tarea referencia un `motor_id`, `image_digest`, conjunto de capacidades, entradas, salidas, configuración validada, límites y precondiciones. Varias tareas pueden usar una misma imagen, por ejemplo `trivy-fs` y `trivy-sbom`.

El planificador toma una fotografía de los datos de entrada al comenzar: `evaluation_id`, producto/componente/repo, commit o hash de fuente, catálogo de motores y digests, versiones de reglas, bases de vulnerabilidades y fecha de obtención, capacidades solicitadas y criterios de cobertura. El plan se fija durante la corrida; no replanificar silenciosamente por actualizaciones externas.

No propone gestión de remediaciones, tendencias históricas o reanudación distribuida como requisito. Deben persistirse resultados y trazabilidad suficientes para interpretar **esa evaluación**, sin sugerir que sus hallazgos siguen vigentes.

## 2. Tipos de dependencia: no son intercambiables

| Tipo | Significado | Regla |
|---|---|---|
| `requires_artifact` (dura) | La tarea necesita una salida material validada de otra tarea | No arranca hasta que el artefacto cumpla tipo/esquema/completitud mínima; ante ausencia, `blocked` con motivo. |
| `after` (orden de operación) | Debe terminar otra tarea antes de empezar, sin exigir éxito si el resultado es independiente | Se libera tras fin de tarea previa, si las precondiciones propias siguen satisfechas. |
| `exclusive_resource` (mutex) | Dos tareas comparten caché/directorio mutable y pueden corromperse si coinciden | El scheduler impide solapamiento para ese recurso; puede elegir orden fijo para reproducibilidad. |
| `requires_snapshot` (dato) | Necesita una base/reglas preparadas y legibles | El preflight valida disponibilidad y fecha; una base ausente bloquea esa tarea; base antigua se declara con limitación de cobertura/inteligencia, sin inventar una antigüedad máxima universal. |
| `applies_if` (condicional) | Aplica a lenguajes, frameworks o archivos detectados | `not_applicable` si se comprobó que no corresponde; `unknown` o `not_evaluated` si faltó evidencia para decidir. |
| `produces` | Salida que consume procesamiento u otra tarea | Publicar solo tras finalizar, validar tipo y tamaño, y mover atómicamente a nombre definitivo. |

Distinguir `blocked` (no ejecutada por falla de dependencia), `skipped/not_applicable` (no correspondía), `not_evaluated` (gap: herramienta ausente o error de planificación), `failed` (intentó ejecutar pero falló), `partial` y `succeeded`. Un código de salida 0 no demuestra una salida válida.

## 3. Secuencia y DAG revisados

```text
A. ANTES DE LA CORRIDA: RELEASE READY
   imágenes por digest descargadas y verificadas + reglas/bases preparadas
   (con actualización programada por fuera del escaneo)

B. SNAPSHOT DE ENTRADA
   preflight de motor/imágenes/recursos/datos de inteligencia
   -> obtener commit/tag exacto o hash de archivo de origen
   -> crear copia de trabajo aislada
   -> inspección de lenguajes, manifests, IaC, especificación OpenAPI y workflows
   -> si aplica, generar lockfiles en copia con política segura
   -> recalcular inventario relevante tras generar lockfiles
   -> construir y validar DAG (artefactos, aplicabilidad, exclusividad y presupuesto)

C. TAREAS EN PARALELO ACOTADO, SEGÚN DAG
   cdxgen(SBOM/CBOM) --[artifact SBOM válido]--> trivy-sbom(SCA)
     └─ si falla/parcial ilegible, fallback cdxgen SBOM/CBOM independientes
        y publicar solamente los artefactos que realmente resulten válidos
   grype(SCA local) ---------------------------------> independiente de cdxgen
   osv(SCA offline) ---------------------------------> independiente de cdxgen
   trivy-fs(secretos + IaC) -------------------------> independiente de cdxgen
   semgrep(SAST) ------------------------------------> independiente
   semgrep-datos(reglas) + presidio -----------------> independientes entre sí
   checkov(IaC/OpenAPI del repo) --------------------> independiente
   bearer -> bearer-dataflow -----------------------> orden secuencial por caché/reglas
     (NO asumir dependencia semántica de hallazgos; verificar requisitos de dataflow)
   scorecard(local) --------------------------------> independiente
   zizmor(workflows de GitHub Actions) -------------> condicional
   guarddog(ecosistema) ----------------------------> condicional

D. BARRERA DE CONSOLIDACIÓN
   todas las tareas terminadas o marcadas `blocked/not_applicable/failed`
   -> validar resultados por esquema, origen y versión
   -> convertir resultados brutos a modelo OMEGA
   -> deduplicar, correlacionar y priorizar
   -> evaluar cobertura por capacidad (incluye fallas y límites)
   -> generar OpenAPI inferido, análisis/diagramas y tres borradores de informes
   -> paquete DD y envío automático/supervisado independiente de aprobación SAE
   -> SAE revisa/aprueba informes luego del procesamiento; fuera del tramo unattended
```

**Nota importante sobre OpenAPI:** `Checkov` puede evaluar una especificación OpenAPI ya presente en el repositorio si su framework aplica. El `openapi.json` inferido por OMEGA se construye en el posprocesamiento actual y **no es insumo previo de Checkov** salvo que se rediseñe explícitamente ese flujo. Inferencia de contrato no equivale a una prueba DAST.

**Nota sobre Bearer:** el código existente programa dataflow después de Bearer por colisión posible de reglas/caché; no hay prueba de que dataflow requiera que el análisis previo encuentre hallazgos o finalice con éxito. Tratar inicialmente como `after + exclusive_resource`; si falla Bearer, decidir por requisitos comprobados de dataflow si puede ejecutarse. Nunca correr ambos simultáneamente contra una caché mutable compartida.

**Nota sobre Node lockfiles:** el mecanismo actual puede crear hasta 20 lockfiles en copias de trabajo usando `npm install --package-lock-only --ignore-scripts`. La nueva arquitectura deberá aplicar límites, no ejecutar scripts, y registrar claramente qué archivos fueron **derivados** y cuáles provienen del commit original. La falla no debe ocultar toda la evaluación; afecta la cobertura de dependencias.

## 4. Contrato declarativo mínimo de motor/tarea

Campos obligatorios de la definición del motor:
- `id`, `version`, `image_digest`, `contract_version`.
- `capabilities` (p. ej., `sca`, `secrets`, `iac`), `applies_if` determinista o `unknown`.
- `tasks` o recetas admitidas, sin argumentos de Docker arbitrarios procedentes de la UI.
- `requires_artifacts` (tipo/esquema/versión y condición de suficiencia), `produces` (tipo/ruta/esquema/validación).
- `after`, `exclusive_resources` por nombre lógico; `required_datasets` y versiones/snapshots.
- `timeout`, `cpu_limit`, `memory_limit`, `max_output_size`, `network_policy`, `allowed_exit_codes`.
- `retry_policy` acotada según clase de fallo; no usar reintentos automáticos para salidas inválidas o fallos deterministas.
- `validation` para salida: existencia, tamaño, JSON/SARIF/CycloneDX según corresponda, coherencia del contenido.
- `normalizer` y versión de esquema OMEGA, para separar la ejecución de la interpretación.

Campos obligatorios del registro de tarea:
- `evaluation_id`, `task_id`, `motor_id`, `image_digest`, `input_refs`, `output_refs`, `state`, `reason`.
- Hora inicio/fin UTC, duración, exit code, número de intentos, digest de output, estado de dataset, log saneado, cobertura afectada.

### Ejemplo ilustrativo (NO implementado)

```yaml
id: trivy-sbom
motor: trivy
image_digest: sha256:<digest-validado-del-release>
capabilities: [sca]
applies_if: "sca_required"
requires_artifacts:
  - id: cyclonedx-sbom
    producer: cdxgen-sbom
    schema: cyclonedx-json
    valid: true
required_datasets: [trivy-vulnerability-db]
produces:
  - id: trivy-sca-result
    schema: trivy-json
exclusive_resources: []
failure_policy: block_task_only
```

## 5. Reglas de runtime y evaluación completa/parte

1. **Preflight obligatorio** valida Core/Runner, imágenes disponibles por digest y entorno de evaluación. Si el conjunto de release está corrupto/inconsistente, informar fallo de preparación; **no improvisar builds ni pulls** durante la corrida. Si existe brecha declarada por motor no incorporado al producto, no confundir con imagen requerida faltante.
2. **Plan congelado por `evaluation_id`:** mismas versiones y reglas durante una corrida; cambio de CVE/KEV/EPSS posterior origina otra fotografía, nunca modificación retroactiva del informe aprobado.
3. **DAG válido:** cada artefacto requerido debe tener productor o entrada externa validada; no permitir ciclos; referencias e IDs únicos; analizar mutex para evitar deadlocks; detectar condiciones imposibles antes de iniciar.
4. **Planificación por estados:** `planned` -> `ready` -> `running` -> `succeeded|partial|failed|timeout|blocked|not_applicable`; estado `not_evaluated` para gaps explícitos. Una salida parcial solo libera consumidores si cumple esquema y suficiencia declarada.
5. **Paralelismo:** limita CPU, RAM, procesos y tareas concurrentes; priorización por ruta crítica y peso estimado, pero **el peso actual no sustituye una dependencia**. Los locks de recursos compartidos forman parte del plan.
6. **Fallback condicionado:** intentar alternativa solo cuando exista estrategia definida y recursos; no reejecutar indiscriminadamente tareas con resultados válidos; un artefacto usable puede conservarse aunque otro producto de la misma herramienta falle.
7. **Timeout/reintentos:** timeout por motor; reintentar como máximo la cantidad definida en su política y únicamente en errores transitorios seguros; un fallo determinista termina con motivo, sin intervención humana.
8. **Barreras de publicación de datos:** producir outputs temporales únicos por tarea/ejecución, validar y publicar atómicamente; evitar reutilización de outputs viejos; el procesamiento solo considera outputs asociados al snapshot actual.
9. **Evaluación parcial:** si falla un motor, las ramas independientes continúan. El informe declara por capacidad qué se evaluó, cómo, con qué limitación y qué falta. SAE puede aprobar condicionadamente con justificación.
10. **Salida unattended:** OMEGA no consulta al usuario durante el scan; concluye como `complete`, `partial` o `failed` y genera borradores cuando los datos lo permitan. La aprobación/publicación SAE no se automatiza.

## 6. Fotografías, evidencia y persistencia mínima

No implementar por defecto **histórico operativo de tareas**, recuperación sofisticada tras restart, gestión de SLAs ni tendencias longitudinales. DefectDojo conserva el ciclo de vida de vulnerabilidades; cada evaluación OMEGA es una observación acotada.

Pero **la inmutabilidad de informes SAE ya aprobados y los logs/evidencias de la fotografía siguen siendo obligatorios**:
- Snapshot de fuentes: commit/hash, fecha de captura, producto/componente/repositorio, alcance evaluado, motor e imagen por digest, versión de reglas, firma o hash de cada base usada, timestamp de última actualización conocida, KEV/EPSS consultados y timestamp, cuando correspondan.
- Logs por tarea con inicio/fin y código de salida, comandos saneados, errores, reasons, checksums de salidas. Retención acotada configurable, protección de secretos y datos sensibles.
- Resultados raw y normalizados relevantes para explicar decisiones; logs por defecto no deben incluir credenciales ni valores de secretos.
- `latest_evaluation` y `latest_approved_report` son referencias distintas. Ninguna fotografía puede alegar seguridad actual o ausencia de vulnerabilidades desconocidas.
- Si Docker/Core se reinicia y la corrida se interrumpe, puede marcarse `interrupted/failed` al reiniciar, conservar lo recuperable y permitir **nuevo escaneo completo**; no exigir reanudación exacta para la PoC. Este criterio no afecta integridad de informes ya aprobados.

## 7. Pruebas de aceptación del DAG (antes de sustituir el pipeline actual)

| ID | Caso | Resultado esperado |
|---|---|---|
| DAG-01 | cdxgen produce SBOM válido | Trivy SCA inicia solo después del SBOM; otras ramas siguen en paralelo. |
| DAG-02 | cdxgen combinado falla | Ejecutar fallback; Trivy solo si SBOM de fallback válido. |
| DAG-03 | CBOM no válida, SBOM sí | Conservar SBOM y ejecutar SCA; CBOM incompleta declarada. |
| DAG-04 | No se consigue SBOM | Trivy SCA `blocked`; Grype/OSV siguen si sus inputs están listos. |
| DAG-05 | Bearer y Dataflow comparten caché | No solaparse; decidir dataflow por requisitos propios, no por presencia de hallazgos. |
| DAG-06 | Falla Semgrep | Seguir otras ramas y declarar cobertura SAST afectada. |
| DAG-07 | No hay GitHub Actions workflows | zizmor `not_applicable`, no `succeeded`. |
| DAG-08 | Falla/falta base offline de OSV | OSV `blocked/failed` según punto de fallo, cobertura SCA afectada; no ocultar antigüedad. |
| DAG-09 | Node sin lockfile | Intentar generación segura en copia si habilitada; registrar salida derivada y limitación. |
| DAG-10 | Corren dos tareas con misma ruta de salida | Aislar rutas por task ID o declarar mutex; nunca sobrescribir resultados. |
| DAG-11 | Se introduce un ciclo o dependencia inexistente | Rechazar plan con error explícito antes de lanzar motores. |
| DAG-12 | Imagen requerida no está descargada | Fallo de preflight; no construir ni descargar durante la evaluación. |
| DAG-13 | Un motor devuelve exit code 0 pero salida JSON inválida | `failed`; no normalizar ni aceptar cobertura como completa. |
| DAG-14 | Reinicio durante corrida PoC | Marcar interrumpida/fallida; conservar evidencias previas y permitir nueva evaluación. |
| DAG-15 | Nueva CVE/actualización de KEV posterior | La fotografía anterior no cambia; fecha/fuente visible; nueva evaluación para nueva fotografía. |
| DAG-16 | Dos ejecuciones del mismo repo | Output aislado por evaluación y commit; no mezclar artefactos. |
| DAG-17 | Tarea dependiente recibe artefacto parcial | Solo liberar si `validation` confirma su suficiencia explícita. |
| DAG-18 | Tarea detectada sin imagen/motor autorizado en catálogo | Gap de cobertura; registrar oportunidad de backlog, no declarar cumplimiento. |

## 8. Estados de diseño y límites de evidencia

**Confirmado por lectura del código actual:** secuencias y mecanismos de fallback mencionados; no se afirma que los tests anteriores se hayan ejecutado ni que el scheduler DAG exista.

**Decisión de producto confirmada:** escaneo desatendido, selección automática de herramientas, imágenes preparadas antes de ejecutar, contenedores efímeros, evidencias por evaluación, informes SAE con aprobación separada y DefectDojo independiente.

**Propuesta técnica de implementación:** contrato declarativo, semántica formal de dependencias, mutex, barrera de consolidación, validación de outputs, política de fallos y pruebas DAG. Antes de implementar, validar contra las versiones actuales de cada motor y las necesidades de aislamiento.
