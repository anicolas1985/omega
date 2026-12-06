# OMEGA v2 · PoC Kubernetes

OMEGA analiza repositorios de software mediante motores aislados. El objetivo de esta versión es demostrar el flujo **crear evaluación → preparar código → ejecutar motores sin red → recuperar evidencia → consultar resultados**.

El catálogo incluye 12 ejecuciones sobre 11 imágenes de escaneo. Trivy comparte imagen para SCA y análisis de archivos. cdxgen, Semgrep, Grype, OSV-Scanner, Checkov, Bearer/Dataflow, Presidio, Scorecard, zizmor y GuardDog completan el catálogo. Los contratos y digests están en `omega/engines.py`, `engine_lock.json` y `extended_lock.json`. La cobertura de una evaluación depende de los controles seleccionados y sus artefactos. DAST (`omega-dast`) valida en un Job sellado los hallazgos de reflexión de Semgrep, y su resultado se muestra como confirmado o descartado en el informe. La comparación integral con la versión 1.5.6 sigue en #68. Consultá la [guía de integraciones](docs/INTEGRACIONES_CONFIGURABLES.md) para configurar los servicios externos.

## Diseño

- `omega-system` ejecuta Core y Worker como Deployments separados. El PVC local `omega-v2-state` guarda la base y los resultados, y `omega-v2-inputs` guarda los ZIP de entrada.
- `omega-exec`: para cada motor se crea un PVC independiente y tres Jobs: preparador confiable, scanner offline y recolector confiable. Los Pods scanner no reciben Secret ni token Kubernetes y quedan bajo `NetworkPolicy` deny-all.
- `omega-bases`: namespace cerrado con `NetworkPolicy` deny-all. El actualizador de la base Trivy es el workflow `omega-bases.yml` (ver más abajo).
- `omega-dast`: namespace de la validación dinámica. Su Job de validación se lanza con dos ConfigMaps creados desde el repo (`ops/dast/arnes.py` y el plan).
- `omega-hygiene`: CronJob cada 30 minutos que borra solo los Pods en fase `Failed` con más de 30 minutos. No toca Pods en ejecución, Secrets ni otros recursos.
- `omega-exec` aplica además una `ValidatingAdmissionPolicy` (`infra/k8s/omega-exec/job-admission.yaml`) que fija imagen, comando, volúmenes y variables de cada Job. Se prueba con `tests/politica_admision.py`.
- Cilium restringe la comunicación del Worker a Kubernetes y de los Jobs confiables al Core.
- `local-path` mantiene el estado solamente en Ganimede. No hay HA ni almacenamiento de objetos.
- El usuario selecciona prioridad crítica, alta, normal o baja. Kubernetes admite los Pods según sus requests; el Worker mantiene un límite de seguridad de hasta cuatro orquestaciones simultáneas.
- Cancelación cooperativa, con separación de estado entre solicitud y confirmación. Se conservan resultados ya recibidos.

## Identidad y aprobación de informes

Todo dato y toda acción requieren sesión. Hay cuatro roles (lector, analista, revisor SAE y admin) y auditoría de solo agregado. Los informes siguen el circuito borrador → revisión → aprobación → publicación, con control de cuatro ojos, versiones inmutables con huella SHA-256 y salida en HTML y PDF. Detalle y recuperación de acceso: `docs/IDENTIDAD_Y_APROBACIONES.md`.

## Acceso inicial

| Interfaz en Ganimede | URL |
| --- | --- |
| Argo CD | https://127.0.0.1:8081/ |
| OMEGA | http://127.0.0.1:8085/v3 |
| ARGUS | http://127.0.0.1:8083/ |

Desde otro equipo con acceso SSH a Ganimede:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 8081:127.0.0.1:8081 -L 8083:127.0.0.1:8083 -L 8085:127.0.0.1:8085 andy@ganimede
```

`http://127.0.0.1:8085/v3` **únicamente en el host Ganimede** después de desplegarse satisfactoriamente. El servicio es accesible por `kubectl port-forward` en loopback, sin Ingress ni puertos públicos. El acceso local usa identidad con roles. La integración con Entra ID requiere configurar el tenant. La contraseña inicial de `admin` queda en `~/.local/share/omega-auth/admin-password` de Ganimede.

Admite evaluar el repositorio sintético de demostración o subir un ZIP (máximo 600 MiB comprimidos y 2 GiB descomprimidos; los ZIP se guardan 7 días). La interfaz v3 admite GitHub y GitLab y permite indicar un token de lectura. Resuelve el commit antes de descargar el archivo de esa revisión. Los motores no tienen red ni acceso a credenciales.

## CI/CD y recuperación

El workflow `.github/workflows/omega-ci-cd.yml` prueba el backend, publica una imagen fijada por digest, actualiza GitOps y utiliza el runner de Ganimede para sincronizar las tres Applications de Argo CD, ejecutar el smoke E2E y mantener el acceso local. Las siguientes versiones **no dependen del runtime legacy**.

Durante el corte inicial se realizó un respaldo verificado del PVC histórico `omega-datos`, que se conserva para recuperación y no se elimina mediante GitOps.

La rama `archive/omega-legacy-pre-v2-20261122` (commit `1e3fad42eac18fc81dce117ae7c7573f47790040`) permite recuperar el código anterior.

El workflow `omega-respaldo.yml` genera un archivo con la base, los resultados y los ZIP disponibles, lo restaura en un directorio temporal y conserva las últimas cuatro copias verificadas por defecto. Los archivos se guardan en `~/.local/share/omega-backups/v2` en Ganimede con permisos privados y hash SHA-256.

La prueba restaura en el mismo volumen por defecto y requiere espacio para los datos descomprimidos más una reserva de 10 GiB. Si ese volumen no alcanza, prepará un directorio privado y escribible en otro volumen de Ganimede y configurá su ruta en la variable de GitHub Actions `OMEGA_BACKUP_RESTORE_DIR`. El workflow muestra en el resumen el espacio libre, el tamaño a extraer y la reserva. La copia final sigue guardándose en el destino del respaldo.

En una ejecución manual, activá `solo_espacio` para consultar el espacio de los volúmenes locales. Para probar un directorio durante un solo respaldo, usá `directorio_restauracion`.

## Actualización de bases independiente

El workflow `.github/workflows/omega-bases.yml` refresca la imagen Trivy offline con DB y Java DB, fija en `omega/engine_lock.json` el digest publicado y dispara el deploy de OMEGA. Se ejecuta por separado, nunca durante una evaluación.

Hoy se lanza **a mano** desde Actions (`workflow_dispatch`). El disparo diario fue retirado porque fallaba al empujar el lock a `main`, que está protegida (`GH006`). Mientras no haya un camino por PR para ese cambio, la base se actualiza con la corrida manual. El Core local sin autenticación no tiene un token de escritura para GitHub.

## Límites pendientes

Actualización automática de bases por PR (hoy manual), Grype, OSV, Checkov, Bearer, Presidio y herramientas restantes, SSO y publicación HTTPS/Let's Encrypt, histórico de hallazgos equivalente a v1, diagnóstico más profundo de cancelaciones y políticas de retención editables. No atribuir a esta PoC capacidades que aún no tiene.
