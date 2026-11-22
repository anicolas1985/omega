# OMEGA v2 | Diseño funcional, arquitectura objetivo y backlog

**Estado:** diseño en elaboración. Decisiones funcionales tomadas en entrevista con el responsable del SAE el 22/11/2026; esta especificación no acredita implementaciones, aprobaciones institucionales, cobertura efectiva ni despliegues nuevos. **Ejecución PoC: Docker y Kubernetes k3d-security-lab sobre la máquina del usuario; Argo CD local solicitado y preparado para instalar. Destino futuro aspiracional: AWS EKS con Argo CD, sin fecha ni infraestructura confirmada.**

**Diseño de ejecución desatendida:** [OMEGA_V2_ORQUESTACION_MOTORES.md](OMEGA_V2_ORQUESTACION_MOTORES.md). **Contrato de dependencias:** [OMEGA_V2_PLANIFICADOR_DAG.md](OMEGA_V2_PLANIFICADOR_DAG.md). La máquina Docker es entorno PoC, no límite arquitectónico; cada evaluación es una fotografía fechada, no estado de seguridad permanente. No implica implementación.\n\n## 1. Propósito y límites

OMEGA es una capacidad técnica del SAE para evaluar la seguridad de componentes de software y producir evidencia, prioridades e informes útiles para los desarrolladores y el CISO. SAE administra los catálogos, las ejecuciones y la publicación de informes. Las células corrigen los problemas detectados. OMEGA envía hallazgos a DefectDojo; la gestión del ciclo de vida, la correlación histórica, los tickets y los SLA corresponden a DefectDojo y a las herramientas/equipos que operan ese proceso. OMEGA no acepta riesgos en nombre del negocio.

Principio de producto: **hallazgo técnico ≠ riesgo de negocio; no detectado ≠ inexistente; aprobado por SAE ≠ riesgo aceptado**.

## 2. Decisiones funcionales acordadas

### 2.1 Catálogo, identidades y permisos
- Jerarquía: **Institución → Producto digital → Componente → Repositorio → Hallazgo**. La asignación producto/componente/repositorio se administra manualmente por SAE en la primera etapa.
- SAE es el usuario y administrador inicial; las células reciben informes, sin acceso directo a la plataforma por ahora.
- Autenticación corporativa mediante SSO/AD o Microsoft Entra ID según infraestructura disponible; RBAC y ámbito de autorización por producto/componente cuando aplique.
- Cuenta local de contingencia (break-glass) independiente del proveedor corporativo de identidad, con secreto único, nunca una contraseña universal o valor por defecto conocido. Requiere auditoría, resguardo y controles antiabuso. La implementación concreta depende del diseño de identidad.

### 2.2 Evaluación
- SAE inicia escaneos bajo demanda o programados, completos por componente o selectivos por repositorio.
- OMEGA detecta tecnologías y determina capacidades aplicables; selecciona y ejecuta los motores disponibles. Diferencia aplicable/evaluada, parcial, no aplicable, no ejecutada, fallida y sin herramienta disponible.
- Si una capacidad necesaria carece de cobertura, se informa como brecha y se propone su incorporación al backlog. No se interpreta como seguridad ni inseguridad del componente.
- Contexto mínimo declarado por SAE: ambiente (producción/no producción/no determinado), exposición a Internet (sí/no/no determinado) y criticidad de negocio (crítica/alta/media/baja/no determinada).
- Priorización: primero evidencia de **explotabilidad**, luego contexto/impacto y después severidad técnica. Separar explotabilidad observada/estimada, severidad, prioridad de tratamiento y riesgo contextual. KEV no prueba explotación en este componente; EPSS no demuestra alcanzabilidad.
- SAE puede clasificar hallazgos como confirmados, falsos positivos o pendientes de validación, conservando evidencia y dato original. Esta clasificación no elimina resultados originales ni altera silenciosamente el envío acordado.
- Resultados parciales pueden aprobarse con justificación de SAE y advertencia explícita de cobertura.

### 2.3 Informes y KRI
- Tres entregables: **Informe Ejecutivo**, **Evaluación Técnica** y **Plan de Remediación**; disponibles en HTML interactivo y PDF, con exportaciones estructuradas de evidencia y formatos de importación compatibles con DefectDojo.
- Informe Ejecutivo: primero **prioridades concretas de acción**; después exposición detectada, cobertura y evidencia/limitaciones. Navegación institucional → producto → componente → hallazgo.
- KRI propios de OMEGA representan la **última fotografía disponible**, cuya vigencia es limitada por cambios de código, exposición e inteligencia (CVE, KEV, EPSS); no afirmar que refleja necesariamente el riesgo de hoy. Mostrar fecha/antigüedad, alcance y fuentes. OMEGA no reemplaza la gestión de remediaciones/SLAs de DefectDojo.
- Los tres informes se generan como borrador; SAE revisa, agrega observaciones, aprueba y publica. Los informes aprobados son **inmutables** y referencian una evaluación concreta. Una evaluación posterior genera nuevos borradores.
- La aprobación de informes es **independiente** de la transferencia de hallazgos a DefectDojo. El envío podrá configurarse por producto/componente como automático o supervisado.
- A DefectDojo se envía la totalidad de los hallazgos, preservando incluso los informativos y la distinción entre indicio/confirmación; no se filtra silenciosamente por severidad o prioridad.
- Correspondencia de organización: **un Product de DefectDojo por producto digital de OMEGA**. Engagements/Tests deben mapear componente/repositorio/evaluación sin perder origen y sin asumir reglas de deduplicación propias de DefectDojo.

### 2.4 Experiencia y arquitectura de seguridad
- UI separada en **Panel de Seguridad** (situación, cobertura, prioridades, informes) y **Administración** (catálogo, ejecuciones, motores, integraciones, accesos).
- Diagramas de arquitectura de seguridad: componentes, comunicaciones, límites de confianza, identidades, datos sensibles y controles. Diferenciar **detectado, inferido, validado por SAE y no determinado**.
- Editor visual integrado para SAE, pero con **modelo estructurado** de nodos, relaciones, evidencia, validación, justificación y usuario.
- En nuevas evaluaciones, reconciliar descubrimientos con intervenciones manuales y señalar contradicciones; nunca reemplazar en silencio lo que SAE validó.
- Plan de remediación inicial: ubicación, evidencia y recomendaciones concretas cuando haya base técnica. Generación asistida de cambios de código queda para evolución futura, sin aplicación automática.
- Motor de herramientas modular: interfaz de adaptador, manifiesto de capacidad/aplicabilidad, versión, limitaciones, entrada/salida, contratos de evidencia y pruebas; habilitación/deshabilitación sencilla sin modificar el núcleo cuando el motor cumpla el contrato.

## 3. Diagnóstico preliminar del repositorio existente (sin evaluación de runtime)

**Inspeccionado:** rama main del repositorio anicolas1985/omega al 22/11/2026, entre otros: compose.yml, Dockerfile, escaner/servicio.py, escaner/programacion.py, escaner/carriles.py, escaner/priorizacion.py, escaner/web.py, escaner/estructura.py, escaner/informe_completo.py y .github/workflows/imagen.yml.

- Servicio actual: un contenedor con web, programador y escáner. Los escaneos son secuenciales entre repositorios; los motores internos pueden ejecutarse en paralelo.
- Persistencia actual: archivos en volumen /datos y montaje de repositorios; configuración/historial local con locks de archivos (fcntl). Esto **no soporta asumir réplicas múltiples sin rediseño**.
- Navegación principal actual centrada en Programación, Escaneo único, Repos, Colecciones, Historial y Ajustes. El rediseño exige jerarquía institucional/producto/componente.
- Informes actuales tienen contenido técnico extenso y modelos inferidos; no equivalen a los tres entregables con aprobación e inmutabilidad requeridos.
- Priorización actual utiliza KEV/EPSS/severidad y lógica propia P0–P4; falta incorporar contexto mínimo formal y evitar mostrar un nivel de riesgo conclusivo sin cobertura/contexto suficientes.
- La integración actual con DefectDojo debe adaptarse a la nueva jerarquía y a la modalidad automática/supervisada.
- Hay una base de herramientas Open Source integradas en código; la selección por capacidades y el contrato de plugins desacoplado requieren diseño/implementación.
- No se verificó el servidor Ganimede ni la existencia de un clúster Kubernetes, Argo CD, Ingress o almacenamiento compatible.

## 4. Despliegue por horizontes: Docker local hoy, EKS + Argo CD después

### Horizonte actual: Docker en la máquina del usuario (decisión confirmada)

- **OMEGA v2 deberá seguir corriendo en Docker, sin exigir Kubernetes ni Argo CD en la máquina local.** Mantener una instalación operable con Docker Compose si continúa siendo el mecanismo vigente del proyecto.
- Conservar el pipeline de tests, build y publicación de imágenes en GHCR; reutilizar una imagen versionada e idealmente fijada por digest.
- Preservar la persistencia de `/datos`, `repos`, informes, configuraciones y evidencias mediante volúmenes/montajes; mantener backup, restauración comprobable y permisos adecuados.
- Aislar configuración del entorno y secretos; evitar rutas host absolutas en el código y acoplamientos a un gestor de despliegue.
- No introducir por obligación réplicas, workers distribuidos ni una base de datos nueva solo para preparar EKS. Diseñar interfaces y migraciones que permitan evolucionar cuando sea necesario.
- **Decisión actualizada:** el usuario quiere Argo CD **ahora** sobre el clúster k3d ya existente para validar GitOps; instalación y prueba pendientes. Las imágenes de OMEGA v2 y su Runner modular siguen siendo desarrollo separado. Docker y Argo CD no son mecanismos equivalentes: Argo administra despliegues Kubernetes sobre k3d y no sustituye al daemon Docker.
- La ubicación exacta de la instalación Docker referida por el usuario **no está verificada**; no asumir que se trata del antiguo entorno Ganimede sin corroboración.

### Horizonte futuro: AWS EKS + Argo CD (objetivo, no compromiso de implementación)

**Distinción:** Argo CD gestiona y reconcilia el estado deseado en Kubernetes; no ejecuta directamente procesos o archivos Docker Compose. OMEGA se ejecutará en Pods de Kubernetes. [Referencia oficial](https://argo-cd.readthedocs.io/en/stable/core_concepts/).

Flujo propuesto:
1. GitHub Actions ejecuta unit tests, build, pruebas de humo y autoescaneo **una vez por commit**; publica una imagen inmutable aprobada por SHA-256 digest.
2. La publicación/promoción actualiza un manifiesto declarativo de despliegue en Git (Kustomize o Helm; elegir según estándar del clúster). No ordena un reemplazo de contenedor por SSH desde el runner.
3. Argo CD detecta el cambio de manifiesto, valida el destino y aplica recursos Kubernetes mediante sync controlado. Para el entorno productivo inicial, evaluar sincronización manual.
4. Kubernetes ejecuta OMEGA en un Deployment **con una sola réplica inicial**, Service interno, probes, límites/requests, usuario no root, filesystem de solo lectura cuando sea viable y PVC(s) para estado y repositorios. Configuración no secreta por ConfigMap; secretos desde un proveedor autorizado, nunca en Git en claro.
5. Ingress protegido y autenticación corporativa antes de exponer la UI; los datos sobre vulnerabilidades y arquitectura requieren autorización real, no solo un proxy.
6. La migración de Ganimede/Compose a Kubernetes requiere **backup, prueba de restauración y comparación** de configuración, repositorios, tokens, programaciones, informes y evidencias. Mantener Compose como fallback hasta la aceptación de la nueva instalación.
7. Evitar acceso al Docker/Podman socket desde Pods. La integración opcional Privado OSS mediante script del host no se da por migrada; diseñar un ejecutor aislado antes de habilitarla.

**Condiciones aún abiertas para un manifiesto ejecutable:** destino/clúster Kubernetes y namespace; instalación y proyecto Argo CD; formato de manifiestos; StorageClass y capacidad PVC; Ingress/TLS/DNS y red de salida; autenticación SSO; secret store; acceso privado a GHCR y Git; estrategia de migración y recuperación. No inventar valores.

### Evolución del runtime
Para la primera migración, mantener **un único servicio/replica** por compatibilidad con locks y ficheros. Para escalar o permitir varias réplicas, diseñar previamente un almacén transaccional para catálogo, aprobaciones, permisos, tareas y estado; separar ejecutores y guardar evidencias en almacenamiento durable adecuado. No introducir una base de datos o microservicios sin validar el caso de uso y la estrategia de migración.

## 5. Implementación por etapas y dependencias

**Fase 0. Línea base y criterios de aceptación (sin cambio de runtime):** inventario de endpoints, procesos, salidas, formatos, pruebas y brechas frente a las decisiones; casos de uso por audiencia. Verificar backup/restore actual.

**Fase 1. Fundaciones de identidad y datos:** jerarquía producto/componente/repositorio; modelo de evaluación y evidencia; autenticación, RBAC, auditoría y contingencia; estado borrador/aprobado inmutable. No exponer nueva UI sin control de acceso.

**Fase 2. Motor y priorización:** catálogo de capacidades y selección automática, aplicabilidad, cobertura y brechas; construir y validar imágenes antes de evaluar; Runner lógicamente desacoplado, DAG tipado (insumo, mutex, aplicabilidad, datos de inteligencia), ejecución desatendida de contenedores efímeros, evidencia por fotografía, aislamiento y priorización con contexto mínimo. No exigir un subsistema complejo de recuperación de tareas para PoC.

**Fase 3. Experiencia y entregables:** panel de seguridad/admin; informes ejecutivo/técnico/remediación; PDF y exportaciones; revisión SAE y diferencias entre evaluaciones parciales/completas.

**Fase 4. Arquitectura visual:** modelo estructurado de elementos, editor, procedencia y reconciliación. Esto tiene dependencias de identidad, datos y versionado.

**Fase 5. PoC local Kubernetes GitOps:** instalar y validar Argo CD en k3d-security-lab según [PR #11](https://github.com/anicolas1985/omega/pull/11) en paralelo con el rediseño del motor. Utilizar OMEGA 1.5.6 como baseline de despliegue aislado antes de promover v2. Conservar Docker/Compose como referencia y alternativa sin comprometer los datos existentes. No exigir EKS para completar las fases funcionales.

**Fase futura, separada del alcance inmediato. AWS EKS + Argo CD:** preparar manifiestos, imagen por digest, secretos, PVC, probes, red, backup/restauración, migración controlada y rollback cuando exista infraestructura y decisión de despliegue. Puede diseñarse su portabilidad ahora, pero **no bloquear la evolución de OMEGA por ausencia de EKS**.

**Fase 6. Aceptación en Docker:** pruebas funcionales, de integridad de evidencia, controles de acceso, reportes, DefectDojo, resiliencia ante fallas y validación operacional. Las pruebas de migración a EKS quedan para la fase futura.

## 6. Backlog de evolución fuera del alcance inicial

- **OMEGA-001:** descubrimiento automático de componentes y relaciones desde código.
- **OMEGA-002:** integración con catálogos corporativos, Backstage e inventarios.
- **OMEGA-003:** reconciliación híbrida del descubrimiento automático con catálogo corporativo y validación SAE.
- **OMEGA-006:** contexto de riesgo ampliado: clasificación de datos, transacciones, dependencias críticas, controles compensatorios y alcance potencial.
- **OMEGA-007:** correlación avanzada entre hallazgos, componentes, dependencias y exposición.
- **OMEGA-008:** análisis asistido por IA y recomendaciones específicas de cambios, con revisión humana.
- Ejecución por eventos externos (GitHub/GitLab) como extensión opcional; no debe bloquear CI/CD.

**Requerimientos del alcance inicial, no backlog diferido:**
- **OMEGA-004:** autenticación corporativa, RBAC y auditoría.
- **OMEGA-005:** autenticación local de contingencia segura, sin credenciales universales.
- **OMEGA-009:** catálogo modular de motores con alta/baja sencilla, contratos y validación.
- **OMEGA-010 (futuro, diferido):** despliegue GitOps de OMEGA en AWS EKS administrado por Argo CD. No es requisito para el uso actual de Docker.

## 7. Riesgos principales y validación pendiente

1. **Control de acceso y exposición de evidencias:** el servidor HTTP actual no debe publicarse detrás de un Ingress sin autenticación/autorización apropiadas.
2. **Persistencia/integridad:** un pod puede reiniciarse o migrar a otro nodo; los locks y los archivos persistentes necesitan pruebas con la StorageClass seleccionada. No usar >1 réplica en la primera migración.
3. **Compatibilidad con DefectDojo:** el envío de todos los hallazgos y la clasificación manual deben preservar el identificador, severidad/evidencia original y evitar cambios semánticos no acordados.
4. **Clasificación del riesgo:** no usar ausencia de hallazgos o cobertura parcial como conclusión de riesgo bajo.
5. **Suministro de herramientas:** nuevos plugins no deben poder ejecutar binarios arbitrarios desde la UI sin un modelo de confianza, validación de procedencia y controles operativos.
6. **Cambio de plataforma:** evitar dos orquestadores activos para el mismo entorno (workflow SSH/Compose y Argo CD); separar y habilitar rutas por entorno y con rollback documentado.
7. **Si se migra a EKS en el futuro:** verificar rutas, hashes, integridad, owner/permisos y restaurabilidad antes de retirar Docker local.

## 8. Estado de trabajo

Este archivo es el punto de partida para diseño y ejecución. Los puntos anteriores son decisiones de producto tomadas en la entrevista o propuestas técnicas identificadas como tales. **No afirma que la nueva arquitectura esté implementada o desplegada**. La elección del clúster y la infraestructura Argo CD es una **dependencia futura**, no un impedimento para el rediseño integral ni para seguir operando OMEGA en Docker local.
