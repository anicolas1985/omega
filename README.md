# OMEGA v2 en Kubernetes

OMEGA analiza repositorios de software mediante motores aislados. El flujo de una evaluación es **crear evaluación → preparar código → ejecutar motores sin red → recuperar evidencia → consultar resultados**.

El catálogo incluye 15 ejecuciones sobre 14 imágenes de escaneo. Trivy comparte imagen para SCA y análisis de archivos. cdxgen, Semgrep, Grype, OSV-Scanner, Checkov, Bearer/Dataflow, Presidio, Scorecard, zizmor, GuardDog, Gitleaks y TruffleHog completan el catálogo. La cobertura de C# suma reglas SAST y de flujo de datos (taint intra-función) de Semgrep y el motor experimental de paquetes NuGet; ver [motores](docs/MOTORES_Y_DISTRIBUCIONES.md#c-y-nuget). Los contratos y digests están en `omega/engines.py`, `engine_lock.json` y `extended_lock.json`. La cobertura de una evaluación depende de los controles seleccionados y sus artefactos. El [control DAST experimental](#alcance-de-dast) queda fuera del catálogo de producción. La comparación integral con la versión 1.5.6 sigue en #68. Consultá la [guía de integraciones](docs/INTEGRACIONES_CONFIGURABLES.md) para configurar los servicios externos.

**Despliegue obligatorio con Argo CD.** Argo CD debe estar instalado y operativo en el clúster antes de desplegar OMEGA. Todos los componentes de OMEGA y sus integraciones se administran desde Git mediante Applications de Argo CD. No se admite Docker Compose como modalidad de instalación. Consultá [instalación y despliegue con Argo CD](#instalación-y-despliegue-con-argo-cd).

**Seguridad.** El mapeo a OWASP ASVS 5.0 nivel 2, OWASP Top 10:2025 y NIST CSF 2.0, con evidencia y pendientes, está en [docs/seguridad](docs/seguridad/README.md). La política de reporte de vulnerabilidades está en [SECURITY.md](SECURITY.md).

## Prerrequisitos de instalación

**El despliegue siempre comienza por Argo CD.** Instalá Argo CD en el clúster de destino, configurá acceso de lectura al repositorio y aplicá la Application raíz `ops/argocd/root.yaml`. Esa raíz administra las Applications y AppProjects del repositorio. OMEGA y sus componentes Kubernetes se despliegan y reconcilian desde Argo CD. La configuración corporativa requiere valores del entorno y una imagen aprobada.

**Guía rápida** · [Requisitos](#qué-debe-estar-disponible) · [Instalación](#instalación-y-despliegue-con-argo-cd) · [Validación](#validación-previa-y-puesta-en-servicio)

### Qué debe estar disponible

Reutilizá los servicios corporativos existentes. Las versiones indicadas son referencias de los manifiestos o herramientas usadas para la validación local. Confirmá la compatibilidad de las versiones instaladas en el clúster de destino.

| Componente | Cuándo se necesita | Responsable sugerido | Comprobación |
| --- | --- | --- | --- |
| Kubernetes | Siempre. Las políticas de admisión usan la API estable de Kubernetes 1.30 o posterior. Usá una versión con soporte vigente. | Plataforma | `kubectl version` y `kubectl api-resources --api-group=admissionregistration.k8s.io` deben mostrar soporte para políticas y bindings. |
| Cilium, DNS y políticas de red | La plantilla requiere `CiliumNetworkPolicy` v2 con DNS y reglas por dominio, además de NetworkPolicy. | Redes | `kubectl get crd ciliumnetworkpolicies.cilium.io`. Confirmá que el DNS del clúster coincida con los selectores y que las políticas se apliquen. |
| Argo CD y Git | Para GitOps. Requiere acceso de lectura al repositorio y soporte de Kustomize con `replacements`. | Plataforma | Revisá el acceso al repo, al clúster y la vista de manifiestos de la Application. |
| Registro OCI y CI | Para publicar las imágenes de OMEGA y descargar las fijadas por digest. | DevOps | Comprobá que el servidor constructor y todos los nodos accedan al registro OCI privado y a las imágenes upstream requeridas, directamente o mediante un espejo autorizado. |
| Volúmenes persistentes | Siempre. StorageClass dinámica RWO con bloqueo de archivos compatible con SQLite WAL. | Almacenamiento | `kubectl get storageclass`. Probá aprovisionamiento, escritura, recuperación y política de retención en preproducción. |
| DNS de OMEGA e Ingress interno | Para acceso corporativo. La plantilla usa `networking.k8s.io/v1`. | Redes y PKI | `kubectl get ingressclass`. Confirmá el dominio, la red interna, HTTPS obligatorio y el Secret TLS antes de publicar. |
| Secrets y RBAC | Siempre. Kubernetes Secrets o un gestor que los materialice en el clúster. | Plataforma y Seguridad | Verificá los nombres, las claves requeridas y las cuentas de servicio sin imprimir valores. |
| Microsoft Entra ID | Para SSO. Aplicación Web de un solo directorio con OIDC v2.0 y roles. | Identidad | Probá un usuario con rol y otro sin asignación. Conservá un administrador local de emergencia. |
| GitLab | Para importar proyectos o actualizarlos por programación. API v4 por HTTPS. | Equipo GitLab | Confirmá la rama, el SHA y la descarga de un proyecto privado de prueba. |
| DefectDojo, PostgreSQL y Valkey | Solo para la integración con DefectDojo. La referencia de laboratorio usa chart 1.9.73, aplicación 3.5.300 y PostgreSQL 17. | AppSec y DBA | Validá la API v2 y una restauración independiente de base y adjuntos. El despliegue corporativo de OMEGA no instala esta integración. |
| Respaldo, registros y alertas | Antes de admitir datos reales. | Operaciones | Definí retención, tiempo de recuperación y pérdida de datos admisible. Verificá restauración, alertas y acceso a registros. |

**Herramientas de administración y CI.** Usá Git, `kubectl` compatible con el servidor y Kustomize integrado (validación local con kubectl 1.33.5 y Kustomize 5.6.0). Para verificar los manifiestos usá Python 3.12 con PyYAML 6. El constructor de imágenes OCI se necesita en CI. Helm 3 solo es necesario para renderizar el chart opcional de DefectDojo. Los nodos no necesitan una instalación manual de los motores.

### Capacidad y disponibilidad

- Core y Worker solicitan cada uno 500 millicores y 512 MiB, con límites de 2 CPU y 2 GiB. Reservá capacidad adicional para los motores. La [cuota de ejecución](infra/k8s/omega-exec/resource-quota.yaml) permite hasta 16 Pods, 4 CPU y 8 GiB en solicitudes agregadas. Son topes de la plantilla. Medí la carga real antes de fijar la concurrencia.
- El estado requiere 5 GiB y las entradas 20 GiB. Cada volumen temporal solicita 1 GiB, con una cuota agregada de 16 GiB en `omega-exec`. Dimensioná también el espacio para respaldos y restauraciones fuera del nodo.
- OMEGA conserva SQLite WAL y una réplica por proceso. Core y Worker comparten el PVC de estado en el mismo nodo por afinidad. Las actualizaciones por reemplazo pueden interrumpir el servicio. Si el SLA exige alta disponibilidad, resolvé esta limitación antes del pase. PostgreSQL corresponde a DefectDojo.

### Instalación y despliegue con Argo CD

El instalador único comprueba el clúster, Cilium, una StorageClass predeterminada y una IngressClass predeterminada. Instala Argo CD antes de registrar la raíz GitOps y las Applications de OMEGA. Ambos servicios comparten el mismo host y puerto de entrada. `/` abre OMEGA y `/argo` abre Argo CD. El instalador pide el certificado, su clave y el namespace del controlador Ingress.

```bash
KUBE_CONTEXT=mi-contexto-kubernetes \\
OMEGA_INGRESS_NAMESPACE=namespace-del-ingress \\
bash ops/instalar.sh
```

Argo CD sigue siempre la última versión de `main`, que debe estar publicada y ser accesible desde Argo CD. `OMEGA_GITOPS_REVISION` (SHA de 40 caracteres) es opcional y solo hace que el instalador espere ese commit. El instalador solicita en forma oculta una contraseña inicial compartida para `admin` en Argo CD y OMEGA. Si faltan los Secrets `omega-registry` en `omega-system` y `omega-exec`, también pide las credenciales de solo lectura del registro (GHCR). Si no se define `KUBE_CONTEXT`, se usa el contexto actual de `kubectl`. Los secretos quedan fuera de Git y Argo CD despliega y reconcilia las cargas de trabajo.

Confirmá que las Applications estén `Synced` y `Healthy` antes de habilitar el servicio.

Ningún recurso de OMEGA debe desplegarse directamente con `kubectl apply`, Helm o Docker Compose. Los scripts de bootstrap solo preparan prerrequisitos y secretos fuera de Git, y registran o sincronizan Applications de Argo CD.

### Preparar la configuración de Argo CD

1. **Prepará el clúster.** En un destino independiente del laboratorio, creá `omega-system`, `omega-exec` y `omega-bases` con Pod Security `restricted`. La plantilla incluye el namespace `omega-hygiene`. Los nombres de las políticas de admisión son globales. Confirmá que no pertenezcan a otra instalación. El namespace de demostración `omega-dast` queda fuera de esta plantilla.
2. **Prepará el registro y CI.** Las imágenes viven en GHCR (`ghcr.io/anicolas1985/omega`), privadas por defecto. Copialas, ajustá los paquetes y creá los secretos de lectura antes de mergear, según [el procedimiento del registro](docs/MIGRAR_REGISTRO.md). Ejecutá `ops/instalar.sh` como el mismo usuario Linux que ejecuta el runner `omega`; el instalador solicita la dirección del registro y las credenciales de lectura (PAT con `read:packages`) para el secreto `omega-registry` del clúster, y además pide un usuario y una clave de publicación distintos de los de lectura, que guarda junto con el endpoint en `~/.config/omega/registry.env` (modo `0600`, texto plano). Ningún workflow ni script usa esas credenciales de publicación (publica `GITHUB_TOKEN`); con GHCR podés poner cualquier usuario y valor, y conviene borrar `REGISTRY_USER` y `REGISTRY_PASSWORD` de ese archivo. `ops/omega/actualizar-bases.sh` toma el endpoint de `OMEGA_REGISTRY` en el entorno. Las validaciones y la publicación de imágenes corren en runners alojados con `GITHUB_TOKEN`; después de integrar a `desa`, CI commitea el digest del backend en `desa`. Producción lo recibe con pass to main. El digest de ceros del overlay de ejemplo impide usar accidentalmente una imagen sin aprobar.
3. **Personalizá la configuración** con la tabla siguiente. Los cambios se revisan en Git. Nunca incluyas contraseñas, tokens o claves privadas en el repositorio.
4. **Prepará los Secrets** antes de sincronizar. En `omega-system` hacen falta `omega-auth` con la clave `admin-password` para el alta inicial y `omega-tls` para el Ingress. En `omega-system` y `omega-exec`, aprovisioná `omega-registry` de solo lectura para el registro indicado en `OMEGA_REGISTRY`. Para Entra usá `omega-oidc` con la clave `client-secret`. La emisión de certificados queda a cargo de la PKI corporativa.
5. **Configurá Argo CD.** El AppProject `omega-corporativo` debe permitir el repositorio, el destino y los cuatro namespaces. Revisá los permisos para Namespace, ValidatingAdmissionPolicy y ValidatingAdmissionPolicyBinding, además de los recursos locales y RBAC. En la Application reemplazá la URL GitOps, el servidor de destino y la revisión por el SHA completo del commit aprobado que contiene la configuración. El servidor predeterminado apunta al clúster donde corre Argo CD. Registrá la Application por separado en el repositorio de plataforma. La sincronización es manual y no habilita borrado automático.

| Dónde | Valor | Efecto |
| --- | --- | --- |
| [Kustomize](infra/overlays/corporativo/kustomization.yaml) | `OMEGA_GITLAB_HOST` | Dominio de GitLab sin esquema, puerto ni ruta. Se propaga al Core y a las reglas DNS y HTTPS de Cilium. |
| Kustomize | `OMEGA_PUBLIC_HOST` | Dominio de OMEGA sin esquema ni ruta. Determina el Ingress y el retorno HTTPS de Entra ID. |
| Kustomize | `OMEGA_STORAGE_CLASS` | Clase para ambos PVC permanentes y los volúmenes temporales. Elegila antes de crear los PVC. Cambiarla después requiere migración de datos. |
| Kustomize | `OMEGA_PROFILE=production` | Activa cookies Secure. El Core rechaza `OMEGA_COOKIE_SECURE=0`. |
| [Acceso](infra/overlays/corporativo/acceso.yaml) | Clase de Ingress, namespace y etiquetas del controlador | Deben coincidir con el controlador interno real. Configurá la redirección a HTTPS y el límite de carga según los ZIP admitidos. |

### Comunicaciones que hay que validar

| Origen | Destino | Protocolo y uso |
| --- | --- | --- |
| Navegador corporativo | OMEGA y Microsoft Entra ID | HTTPS 443 para la interfaz y el inicio de sesión |
| Ingress interno | Core | TCP 8080 para `/` exacto, `/v3` y `/api`. Las rutas `/internal` permanecen fuera del Ingress. |
| Core | GitLab configurado y `login.microsoftonline.com` | HTTPS 443. Verificá DNS interno, confianza TLS y reglas de proxy o firewall. |
| Core | GitHub, CISA y FIRST | HTTPS 443 según las [integraciones habilitadas](infra/k8s/omega-system/core-inteligencia-egress.yaml). Revisá las salidas permitidas antes de aprobarlas. |
| Core, Worker y limpieza | API de Kubernetes | HTTPS del clúster según RBAC. Los Pods que resuelven nombres necesitan DNS TCP/UDP 53. |
| Transferencia | Core | TCP 8080 dentro del clúster. Los motores aislados conservan la denegación de red. |
| Preparación de dependencias | Registros de paquetes autorizados | HTTPS 443 según la [política específica](infra/k8s/omega-exec/deps-egress-policy.yaml). |
| Argo CD y nodos | Git y registros de imágenes | Acceso de lectura a los destinos aprobados. Configurá sus credenciales por separado. |

### Validación previa y puesta en servicio

Desde la raíz del repo, en Bash, verificá primero la estructura sin conectar al clúster.

```bash
set -o pipefail
kubectl kustomize infra/overlays/corporativo |
  python3 ops/omega/validar_corporativo.py --plantilla
```

Antes de sincronizar, repetí la validación **sin** `--plantilla` con los valores definitivos. Comprobá el contexto de destino. Si la Application se administra en otro repositorio, pasá su archivo con `--application ruta/al/archivo.yaml`. El ensayo contra el servidor requiere los namespaces y las API ya disponibles.

```bash
kubectl config current-context
kubectl kustomize infra/overlays/corporativo |
  python3 ops/omega/validar_corporativo.py
kubectl kustomize infra/overlays/corporativo |
  kubectl apply --dry-run=server -f -
```

- [ ] Revisá el diff en Argo CD. Sincronizá primero en preproducción. Confirmá el estado de los PVC, que ambos Pods estén listos en el mismo nodo y que `/v3` abra por HTTPS.
- [ ] **GitLab.** En Ajustes → Integraciones, confirmá el dominio antes de ingresar credenciales. Usá la URL HTTPS completa y un token de proyecto de lectura con vencimiento y alcance `read_api`. Guardalo en la bóveda de secretos con un alias git*: las programaciones usan el alias de la fuente original. Verificá el SHA de una ejecución manual y una programada. Consultá la [guía de rotación](docs/INTEGRACIONES_CONFIGURABLES.md#gitlab-corporativo).
- [ ] **Entra ID.** Registrá `https://omega.empresa.example/api/oidc/callback` con el dominio real. Asigná los roles de aplicación, configurá Tenant ID y Client ID en Ajustes → Identidad (SSO) y seguí la [prueba de aceptación](docs/IDENTIDAD_Y_APROBACIONES.md#sso-con-microsoft-entra-id). El estado habilitado por sí solo no confirma un ingreso real.
- [ ] **Operación.** Ejecutá una evaluación de demostración y descargá el informe. Probá la restauración en un destino aislado. Configurá alertas de espacio, indisponibilidad del Core, fallas del Worker y vencimiento de secretos. Ante una regresión, pausá nuevas evaluaciones y revisá la compatibilidad de la base antes de volver a la revisión GitOps anterior.

## Diseño

- `omega-system` ejecuta Core y Worker como Deployments separados. El PVC `omega-v2-state` guarda la base y los resultados, y `omega-v2-inputs` guarda los ZIP de entrada.
- `omega-exec`: para cada motor se crea un PVC independiente y tres Jobs: preparador confiable, scanner offline y recolector confiable. Los Pods scanner no reciben Secret ni token Kubernetes y quedan bajo `NetworkPolicy` deny-all.
- `omega-bases`: namespace cerrado con `NetworkPolicy` deny-all. Las bases offline se actualizan fuera del clúster en el servidor.
- El namespace de demostración `omega-dast` pertenece exclusivamente al laboratorio.
- `omega-hygiene`: CronJob cada 30 minutos que borra solo los Pods en fase `Failed` con más de 30 minutos. No toca Pods en ejecución, Secrets ni otros recursos.
- `omega-exec` aplica además una `ValidatingAdmissionPolicy` (`infra/k8s/omega-exec/job-admission.yaml`) que fija imagen, comando, volúmenes y variables de cada Job. Se prueba con `tests/politica_admision.py`, que toma el registro de la propia política.
- Cilium restringe la comunicación del Worker a Kubernetes y de los Jobs confiables al Core.
- En el laboratorio, `local-path` mantiene el estado en el entorno de despliegue. En producción se usa la clase de almacenamiento configurada. Ningún perfil proporciona alta disponibilidad de SQLite.
- El usuario selecciona prioridad crítica, alta, normal o baja. Kubernetes admite los Pods según sus requests; el Worker ejecuta por defecto dos evaluaciones simultáneas (`OMEGA_WORKER_MAX_EVALUACIONES`, de 1 a 4) y hasta tres motores por evaluación (`OMEGA_WORKER_MAX_MOTORES`). En el clúster están en 1 y 1 para un servidor de 8 GiB y 4 CPU (cuotas en `infra/k8s/omega-exec/resource-quota.yaml`); al crecer el servidor, subir las cuotas y esas variables juntas.
- Cancelación cooperativa, con separación de estado entre solicitud y confirmación. Se conservan resultados ya recibidos.

## Alcance de DAST

**En producción el motor DAST está deshabilitado.** Con `OMEGA_PROFILE=production`, Core y Worker excluyen la imagen experimental. La revisión de origen declarada en `omega/engine_lock.json` todavía no acredita que la imagen corresponda al código actual. Revisá los perfiles y las programaciones heredadas del laboratorio. Si incluyen DAST, OMEGA rechaza la selección y hay que actualizarlos antes de usarlos.

El alcance experimental se limita a determinados hallazgos de reflexión de Semgrep. No acredita cobertura de todas las rutas, autenticación con Entra ID, permisos entre roles ni lógica de negocio.

En **Validaciones DAST**, elegí una evaluación. El panel y el informe técnico v3 muestran la última carga y su origen. El panel permite consultar los diez resúmenes más recientes. La cobertura se calcula únicamente sobre los registros recibidos.

| Estado | Cómo se cuenta |
|---|---|
| Confirmado (`validado`) | Hay evidencia a favor del hallazgo. Cuenta como veredicto. |
| Descartado (`descartado`) | La prueba no confirmó ese caso. Cuenta como veredicto. |
| No probado (`no_probado`) | Pendiente por falta de prueba. |
| Inconcluso (`inconcluso`) | Pendiente por evidencia insuficiente. |
| Error técnico (`error_tecnico`) | Pendiente por un fallo de ejecución. |
| No aplicable (`no_aplicable`) | Se excluye de los casos aplicables. |

Por ejemplo, con un confirmado, un descartado, un error técnico y un caso no aplicable, hay **2 de 3 casos aplicables con veredicto** y uno pendiente. Una carga vacía no acredita cobertura.

**Decisión de CI en `/gate`.** Solo se usa el artefacto del motor tras verificar su huella. Una [importación por API](docs/API_CORE.md#resultados-dast) cambia el detalle visible y conserva el historial de resúmenes, sin modificar el artefacto ni la decisión. El informe con DAST experimental queda parcial. Si DAST es bloqueante, un hallazgo confirmado o un artefacto ausente o inválido impide la aprobación. En los demás casos el control queda incompleto. Si es informativo, los controles bloqueantes deciden la aprobación. DAST por sí solo nunca aprueba una evaluación.

El cliente `ops/omega/omega-ci.py` evalúa la cobertura global del informe. Cuando la cobertura es parcial, devuelve código 2 aunque la política de `/gate` permita aprobar otros controles.

## Identidad e informes

Para consultar evaluaciones, iniciá sesión con una cuenta que tenga permiso de lectura. OMEGA admite cinco roles (`lector`, `analista`, `revisor`, `admin` y `auditor`) y conserva un registro de auditoría de solo agregado. Los informes se aprueban dentro de OMEGA con control de cuatro ojos: el analista congela una versión con su huella SHA-256 y la envía, y la decide un revisor distinto de quien la preparó o envió (ver [identidad y aprobaciones](docs/IDENTIDAD_Y_APROBACIONES.md)). La aceptación de riesgo de cada hallazgo se sigue gestionando en DefectDojo.

### Plazos de remediación

Cada hallazgo tiene un plazo según su prioridad: P0 2 días, P1 7, P2 30, P3 90 y P4 180. Son valores iniciales; la política vigente la fija el comité y se cambia en un solo lugar, `PLAZO_DIAS` en `omega/plazos.py`.

El plazo corre desde la primera evaluación del repositorio, en la misma rama, que detectó el hallazgo. Un hallazgo figura **por vencer** cuando pasó el 75 % del plazo (`POR_VENCER`), **vencido** cuando se cumplió, y **resuelto** cuando una evaluación posterior en la que corrió su motor ya no lo trae. Si reaparece, el plazo empieza de nuevo. Las evaluaciones sin repositorio del catálogo no tienen historia: el plazo corre desde la evaluación misma. Se ve en el resultado de la evaluación, en cada hallazgo, en el informe ejecutivo y en el plan de remediación.

**Métricas.** El panel de Inicio suma un cuadro de Remediación (abiertos, vencidos, por vencer y tiempo mediano de resolución, también por prioridad) y la columna "Abiertos al cierre" en los datos por fecha. El informe ejecutivo trae lo mismo para el repositorio y la rama, con los abiertos de las últimas seis evaluaciones. El tiempo de resolución va de la primera detección a la evaluación que ya no trae el hallazgo, así que su precisión depende de la frecuencia de las evaluaciones.

### Consultar o descargar un informe

Con una sesión activa, reemplazá `{id}` por el identificador de la evaluación y abrí la ruta en el navegador. Podés cambiar `tecnico` por `ejecutivo` o `remediacion`.

| Acción | Ruta |
| --- | --- |
| Leer el informe en HTML | `/api/evaluations/{id}/reports/tecnico` |
| Descargar el PDF | `/api/evaluations/{id}/reports/tecnico?format=pdf` |
| Consultar el JSON | `/api/evaluations/{id}/reports/tecnico?format=json` |
| Descargar el archivo JSON | `/api/evaluations/{id}/reports/tecnico?format=json&download=1` |

Si el ZIP ya no está disponible y existe una versión guardada del tipo solicitado, el Core verifica la huella SHA-256 de la más reciente. Si la huella no coincide, la API devuelve HTTP 500 sin entregar el contenido. Conservá la referencia del error para buscarla en el registro del Core.

## Acceso a los servicios

Argo CD se publica según la configuración de acceso del clúster. OMEGA se accede mediante el Ingress definido en la configuración del entorno. Cada entorno tiene un solo punto de acceso: producción en `https://<host>/` (con `/v3` y `/api` sin prefijo), desarrollo en `https://<host>:8443/` (entrypoint `desa` de Traefik) y Argo CD en `/argo`. Ya no existen `/omega` ni `/desa/omega`. Cada entorno usa su propia cookie de sesión (`omega_sesion` en prod, `omega_sesion_desa` en desa) porque las cookies no distinguen el puerto. `OMEGA_PREFIJO` sigue soportado para quien publique el Core bajo una ruta (overlay corporativo), pero prod y desa no lo configuran. Con Entra ID, la URL de retorno pasa a `https://<host>/api/oidc/callback` en prod y `https://<host>:8443/api/oidc/callback` en desa: hay que actualizarla en el registro de la aplicación del tenant de Entra ID. Diferencia decidida con la especificación (20/12/2026): producción sigue en la rama `main` y en los namespaces `omega-system`/`omega-exec`, y desarrollo en `omega-system-desa`/`omega-exec-desa`. No se crean la rama `prod` ni los namespaces `omega-prod`/`omega-desa`, porque moverlos exigiría migrar los PVC con la base de producción. La contraseña inicial de `admin` se genera durante el bootstrap y queda en `~/.local/share/omega-auth/admin-password` en el host que ejecuta el instalador. Para usar Entra ID hay que configurar el tenant.

Promoción desa → main (especificación v1, §1 y §2B): la pestaña Ajustes → Imágenes lista los PR abiertos de `desa` hacia `main` y tiene un botón para abrir uno. No fusiona ni activa auto-merge: la aprobación sigue en GitHub. El repositorio sale de `OMEGA_PROMOCION_REPO` y el token de GitHub (permiso `pull-requests: write`) se guarda en la bóveda con el alias de `OMEGA_PROMOCION_ALIAS` (`promocion_github`). Diferencia decidida con la especificación (20/12/2026): Ajustes sigue guardándose en la base de OMEGA, no como YAML por PR.

El Core usa `OMEGA_PROFILE=local` por defecto para el acceso HTTP por túnel. Si publicás OMEGA por HTTPS, definí `OMEGA_PROFILE=production`. Este perfil activa el atributo `Secure` de la cookie de sesión y rechaza el arranque con `OMEGA_COOKIE_SECURE=0`. La terminación HTTPS se configura por separado.

La interfaz permite evaluar el repositorio sintético de demostración o subir un ZIP (máximo 600 MiB comprimidos y 2 GiB descomprimidos; los ZIP se guardan 7 días). La interfaz v3 admite GitHub y GitLab con un secreto obligatorio de la bóveda del entorno (alias git*), que se verifica con `git ls-remote` antes de descargar nada. Resuelve el commit antes de descargar el archivo de esa revisión. Los motores no tienen red ni acceso a credenciales.

## Datos de DefectDojo

La instalación opcional de laboratorio fija la imagen de PostgreSQL por digest SHA-256. El chart solicita un volumen persistente de 5 GiB (`defectdojo-django-media`) para los adjuntos.

**Antes de reemplazar el Pod de Django**, respaldá los adjuntos de `/app/media`. El volumen nuevo empieza vacío. Restaurá los archivos y verificá una descarga antes de reabrir el servicio. El respaldo de OMEGA no incluye los datos de DefectDojo. Consultá la [guía de migración y despliegue](ops/defectdojo/README.md).

## CI/CD y recuperación del laboratorio

El workflow `.github/workflows/omega-ci-cd.yml` prueba el backend, publica una imagen fijada por digest, actualiza GitOps y utiliza el runner de despliegue para sincronizar las Applications de Argo CD, ejecutar el smoke E2E y mantener el acceso local. Las siguientes versiones **no dependen del runtime legacy**.

Durante el corte inicial se realizó un respaldo verificado del PVC histórico `omega-datos`, que se conserva para recuperación y no se elimina mediante GitOps.

El [archivo de OMEGA 1.5.6](https://github.com/anicolas1985/omega/tree/1e3fad42eac18fc81dce117ae7c7573f47790040) conserva el código anterior, incluidos los módulos de `escaner` que usan los motores adicionales. La referencia histórica `archive/omega-legacy-pre-v2-20261122` apunta a ese mismo commit.

Para instalar OMEGA en otro entorno, configurá el registro OCI, el digest aprobado y los datos del overlay corporativo. Las imágenes de producción se construyen en el servidor OMEGA y Argo CD las despliega desde el estado versionado en Git.

El workflow `omega-respaldo.yml` genera un archivo con la base, los resultados y los ZIP disponibles, lo restaura en un directorio temporal y conserva las últimas cuatro copias verificadas por defecto. Los archivos se guardan en `~/.local/share/omega-backups/v2` en el entorno de despliegue con permisos privados y hash SHA-256.

La prueba restaura en el mismo volumen por defecto y requiere espacio para los datos descomprimidos más una reserva de 10 GiB. Si ese volumen no alcanza, prepará un directorio privado y escribible en otro volumen del entorno de despliegue y configurá su ruta en la variable de GitHub Actions `OMEGA_BACKUP_RESTORE_DIR`. El workflow muestra en el resumen el espacio libre, el tamaño a extraer y la reserva. La copia final sigue guardándose en el destino del respaldo.

En una ejecución manual, activá `solo_espacio` para consultar el espacio de los volúmenes locales. Para probar un directorio durante un solo respaldo, usá `directorio_restauracion`.

### Actualizar el servidor a mano después de un `git pull`

Si el runner no está o no querés esperar al CI, en el servidor y dentro del repositorio:

| Script | Entorno | Rama |
|---|---|---|
| `git pull && bash ops/omega/actualizar-desa.sh` | desa | `desa` |
| `git pull && bash ops/omega/actualizar-main.sh` | prod | `main` |

Cada uno despliega el último commit de esa rama en GitHub, porque Argo CD lee GitHub y no la carpeta local. Si el checkout está en esa rama, exige que tu commit sea el mismo de GitHub: si falta un `git pull` o hay commits sin subir, se frena. Después fuerza a Argo a releer la rama, sincroniza las Applications de OMEGA que la siguen y espera a que queden `Synced` y `Healthy` y a que el Core y el Worker terminen el rollout. No construye imágenes: el backend corre el digest fijado en Git (lo promueve `publicar` en desa). Variables opcionales: `ESPERA_S` (por defecto 600) y `KUBE_CONTEXT`. La lógica común está en `ops/omega/actualizar-entorno.sh`.

## Actualización de bases en el laboratorio

Trivy, Grype y OSV usan [bases persistentes de actualización manual](docs/BASES_OFFLINE.md). El build y el despliegue no actualizan las bases. Las imágenes anteriores funcionan hasta activar el PVC.

## Límites pendientes

Quedan pendientes la validación del Ingress con la PKI corporativa, el histórico de hallazgos equivalente al de v1, un diagnóstico más detallado de las cancelaciones y las políticas de retención editables.
