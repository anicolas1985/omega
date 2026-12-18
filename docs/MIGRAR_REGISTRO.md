# Migrar OMEGA a otro propietario y registro de imágenes

Esta guía deja a OMEGA independiente del propietario actual (`anicolas1985`): el repositorio de GitHub y los paquetes de GHCR (`ghcr.io/anicolas1985/omega-v2-*`) pasan a una organización propia. Hoy no cambia nada: sin configuración, el registro sigue siendo `ghcr.io/anicolas1985`.

## Cómo queda definido el registro

| Dónde | Qué fija | Cómo se cambia |
|---|---|---|
| `OMEGA_REGISTRY` (variable de entorno del Core y del Worker) | Prefijo (host y espacio de nombres) que aceptan los validadores de imágenes de `omega/engines.py`, `omega/extended.py` y `omega/worker.py`. Siempre por digest. | Overlay corporativo (ver abajo) o `docker/.env`. Valor por defecto en `omega/config.py` (`DEFAULT_REGISTRY`). |
| Variable `registry` de `infra/k8s/omega-exec/job-admission.yaml` | Prefijo que acepta la política de admisión para los Jobs de los motores. Es el único literal de la política. | El overlay corporativo la reemplaza desde `OMEGA_REGISTRY`. |
| `omega/engine_lock.json`, `omega/extended_lock.json`, `BASE_IMAGES` de `omega/engines.py`, `deployment.yaml` | Referencias por digest ya publicadas, con su prefijo. | `ops/omega/migrar_registro.py reescribir`. |
| Variable de repositorio `OMEGA_REGISTRY` (opcional) | Destino de las publicaciones de los workflows. Sin ella: `ghcr.io/<propietario del repositorio en minúsculas>`. | Settings, Secrets and variables, Actions, Variables. |
| `ops/argocd/**` y `ops/omega/argocd-applicationset.yaml` | `repoURL` del repositorio GitOps. | `ops/omega/argocd-repo.sh`. |

Con otro registro, el Core y el Worker rechazan al arrancar o al leer los lock las imágenes del prefijo anterior ("Digest no válido para ..."). Es intencional: falla cerrado en vez de aceptar imágenes de dos registros.

Los workflows siguen usando GHCR como servicio (`docker login` contra el host de `OMEGA_REGISTRY`), pero el host y el espacio de nombres salen de la variable. Otro registro distinto de GHCR sirve para el clúster y para `migrar_registro.py`; para publicar desde los workflows habría que adaptar las credenciales (hoy `GITHUB_TOKEN`).

## Orden exacto

Cada paso depende del anterior. El registro viejo se conserva hasta el paso 10.

1. **Crear la organización de destino.** Crear la organización de GitHub, elegir el espacio de nombres en minúsculas (por ejemplo `ghcr.io/mi-organizacion`) y comprobar que la organización permite crear paquetes. Crear dos tokens clásicos (GHCR no acepta tokens de grano fino para paquetes): uno con `read:packages` para el origen y uno con `write:packages` y `read:packages` para el destino, a nombre de un usuario con permiso de escritura en la organización.
2. **Anotar el digest de la base 1.5.6.** Es la imagen `omega:1.5.6` que usa `omega-motores-adicionales.yml` y no figura en el repositorio: `crane digest ghcr.io/anicolas1985/omega:1.5.6`. Si no se puede leer, usar la alternativa del paso 3b.
3. **Copiar las imágenes con la herramienta, antes de transferir nada.**
   - Iniciar sesión en los dos registros: `crane auth login ghcr.io -u USUARIO --password-stdin` (una vez por cuenta; si origen y destino comparten host `ghcr.io`, usar primero el token de lectura del origen para simular y el de escritura para aplicar, o `docker login` con un token que tenga ambos permisos).
   - Simular (no toca la red): `python3 ops/omega/migrar_registro.py copiar --destino ghcr.io/mi-organizacion --base sha256:<digest 1.5.6>`.
   - Aplicar: el mismo comando con `--aplicar`. Copia el manifiesto tal cual (`crane copy`, o `skopeo copy --all --preserve-digests` con `--herramienta skopeo`) y falla si el digest del destino no es idéntico al del origen. Ejecutarlo de nuevo es seguro.
   - **3b. Alternativa para la base:** sin acceso a la imagen original, ejecutar el workflow manual `omega-base-legacy.yml`, que reconstruye 1.5.6 desde el commit `1e3fad42` y la publica en el registro configurado. Esa imagen tiene un digest nuevo (no es idéntica bit a bit, porque apt, pip y npm resuelven versiones al construir). Hay que usar ese digest en `--base` de `motores/adicionales/publicar.py` y volver a publicar los motores adicionales (`omega-motores-adicionales.yml`), que actualizan `omega/extended_lock.json`. Se construye sin certificados privados: `certs/` del commit solo trae `LEEME.md` y el script de instalación de la CA no hace nada sin archivos `.crt`. Solo hace falta una CA propia si la red del runner inspecciona TLS.
4. **Decidir visibilidad y acceso de los paquetes.** Los paquetes copiados nacen privados. Para que los workflows publiquen, cada paquete (Package settings) debe vincularse al repositorio o darle al repositorio el rol Write en "Manage Actions access". Para que el clúster los lea:
   - **Privados (recomendado):** crear el secreto `omega-ghcr` (tipo `kubernetes.io/dockerconfigjson`) con un token `read:packages` de la organización nueva, en `omega-system` y `omega-exec`. El nombre debe ser exactamente `omega-ghcr`: la política de admisión solo permite ese `imagePullSecret`. En Docker local, `docker login` con ese token.
   - **Públicos:** no necesitan secreto de lectura, pero **no se recomienda**: `omega-v2-trivy-offline` contiene las bases offline de Trivy y `omega` (1.5.6) contiene la distribución histórica completa con sus herramientas y reglas. Revisar licencias y términos de las bases antes de publicarlas.
5. **Transferir el repositorio** (Settings, Danger Zone, Transfer) a la organización. GitHub redirige las URL web y de Git del repositorio, **no** las de los paquetes (ver Riesgos). Después:
   - Recrear los secretos y variables de Actions que falten (no asumir que se conservan; comprobarlos uno por uno). Los secretos de usuario u organización anteriores no acompañan al repositorio.
   - Revisar reglas de protección de ramas y entornos (Environments).
   - **Re-registrar el runner el entorno de despliegue** (`self-hosted, linux, omega`) en la organización o el repositorio nuevo: generar un token de registro, ejecutar `config.sh remove` con el token viejo y `config.sh --url <repo nuevo> --labels self-hosted,linux,omega`, y confirmar que aparece en línea. Hasta entonces los jobs `desplegar` quedan en cola.
   - Si hay variable de repositorio `OMEGA_REGISTRY`, crearla (por ejemplo `ghcr.io/mi-organizacion`). Sin ella se usa el propietario del repositorio en minúsculas.
   - Crear la variable de repositorio `OMEGA_ORIGEN_REPO` con el valor `anicolas1985/omega`. La imagen del backend vigente conserva en su etiqueta OCI el repositorio anterior; `ops/omega/validar-digest-gitops.sh verificar` lo compara con el repositorio actual y, sin esta variable, rechaza esa imagen. Borrarla cuando se promueva la primera imagen construida en el repositorio nuevo.
6. **Reescribir las referencias del repositorio** en una rama:
   ```
   python3 ops/omega/migrar_registro.py reescribir --destino ghcr.io/mi-organizacion --aplicar
   bash ops/omega/argocd-repo.sh --aplicar https://github.com/mi-organizacion/omega.git
   ```
   El primero cambia el prefijo en `omega/config.py` (valor por defecto), `omega/engines.py`, los dos lock, `deployment.yaml`, el overlay corporativo y la variable de la política. El segundo cambia las siete `repoURL` de Argo CD. Sin `--aplicar` ambos solo muestran lo que harían. Después ejecutar la suite completa y `python3 tests/politica_admision.py`.
   En el overlay corporativo, `OMEGA_REGISTRY` (ConfigMap `omega-entorno`) queda como única fuente: el Core, el Worker, el prefijo de la imagen del backend y la política salen de ahí. Con el digest ya aprobado en `images:` no hay que tocar nada más.
   Si el origen de Argo CD del overlay corporativo (`ops/omega/argocd-corporativo.yaml`) vive en otro Git, no cambia.
7. **Credenciales de Argo CD.** Registrar el repositorio nuevo en Argo CD (`argocd repo add https://github.com/mi-organizacion/omega.git` con una clave de despliegue de solo lectura o un token de solo lectura) antes de fusionar el PR del paso 6. Los repositorios privados no heredan las credenciales del anterior.
8. **Fusionar y sincronizar de una sola vez.** Fusionar el PR de los pasos 6 y 7. La política de admisión, los Deployments y los lock deben aplicarse en la misma sincronización: si la política cambia sola, el Worker crea Jobs con el prefijo viejo y se denegan (falla cerrado), y al revés. La primera ejecución del CI en `main` construye un candidato nuevo (el código de `omega/` cambió), lo publica en el registro nuevo y abre el PR de promoción del digest.
9. **Verificar.** `bash ops/omega/test-admission.sh` debe terminar con `ERRORES: 0` (los 30 casos de ataque deben seguir denegados), una evaluación de prueba debe correr con todos sus motores y los Jobs deben bajar sus imágenes del registro nuevo. `docker/compose.yaml`: con `OMEGA_REGISTRY` en `docker/.env`.
10. **Dar de baja lo viejo**, después de un período de observación acordado: borrar los paquetes de `ghcr.io/anicolas1985`, revocar los tokens clásicos y el secreto `omega-ghcr` anterior, retirar el runner viejo y borrar `OMEGA_ORIGEN_REPO`.

## Riesgos

- **Consolidación de ramas.** `omega-consolidar-ramas.yml` y `.github/omega-consolidacion/consolidar.py` siguen fijados a `anicolas1985/omega` (el inventario de ramas revisado solo vale para ese repositorio). Tras transferir, el job `consolidar` se omite. Si se quiere conservarlo, hay que revisar el inventario y cambiar `REPO` y la condición en un PR aparte.
- **Variable `OMEGA_REGISTRY` y manifiesto.** `validar-digest-gitops.sh imagen` exige que las imágenes y las env `OMEGA_REGISTRY` de Core y Worker del Deployment coincidan con el registro de la CI. Definir la variable de repositorio antes de fusionar el paso 6 deja la CI en rojo (falla cerrado) en vez de promover un manifiesto desfasado.

- **GHCR no redirige paquetes al transferir un repositorio.** `ghcr.io/anicolas1985/omega-v2-backend` sigue siendo del usuario anterior. Un paquete se mueve por separado y entonces cambia de espacio de nombres sin redirección. Cualquier referencia vieja deja de resolver cuando se borra el paquete o se revoca el acceso.
- **Transferir antes de copiar** deja la CI sin acceso de lectura a las imágenes del lock (`docker pull` del Trivy fijado) y rompe `desplegar`. Por eso la copia va primero.
- **Reescribir antes de que existan las imágenes en el destino** produce `ImagePullBackOff` y CI en rojo. Comprobar con `crane digest <destino>/<paquete>@<digest>`.
- **Cambiar `OMEGA_REGISTRY` sin reescribir los lock** hace que el Core no arranque a evaluar (rechaza las referencias con el prefijo viejo). Es el comportamiento esperado.
- **Política y Worker desfasados** (distinto registro) deniegan todos los Jobs. No abre nada: solo detiene las evaluaciones.
- **Digest idéntico solo si se copia el manifiesto tal cual.** `docker pull` y `docker push` pueden cambiar el digest en imágenes multiplataforma. Usar siempre la herramienta de esta guía, que verifica la igualdad.
- **Paquetes públicos** exponen las bases de Trivy y la distribución 1.5.6. Mantenerlos privados salvo revisión.
- **Etiqueta de origen de la imagen.** Sin `OMEGA_ORIGEN_REPO` la CI rechaza la imagen vigente tras la transferencia (paso 5).
- **Lo no verificado en un clúster real** (ver el resumen de pruebas en la tarea): `test-admission.sh` contra el API server con el nuevo registro, el reemplazo del overlay en Argo CD, el workflow `omega-base-legacy.yml` y las publicaciones de los workflows con otro propietario.

## Cómo volver atrás

Los digests no cambian, así que volver es cambiar el prefijo.

1. Mientras el registro viejo siga vivo (por eso el paso 10 es el último): revertir con `git revert` el PR del paso 6, o ejecutar `migrar_registro.py reescribir --origen ghcr.io/mi-organizacion --destino ghcr.io/anicolas1985 --aplicar` y `argocd-repo.sh --aplicar <URL anterior>`.
2. Sincronizar Argo CD para que política, Deployments y lock vuelvan juntos.
3. Si ya se borró el registro viejo: copiar de vuelta con `migrar_registro.py copiar --origen ghcr.io/mi-organizacion --destino <registro anterior> --aplicar` (mismas verificaciones) y repetir el punto 1.
4. Si el repositorio ya se transfirió y hay que volver, transferirlo de nuevo a su propietario original y re-registrar el runner.

## Pruebas automáticas de esta migración

- `tests/test_registro.py`: formato de `OMEGA_REGISTRY`, patrones derivados (sin metacaracteres, solo digest), política con otro registro (30 casos de ataque más los de prefijo ajeno), overlay con un solo valor, `argocd-repo.sh`, y un control que falla si el literal `anicolas1985` aparece fuera de la lista permitida.
- `tests/test_migrar_registro.py`: lectura de referencias, verificación de digest, errores de autenticación y, si existen `registry` y `crane` en el `PATH`, copia real entre dos registros locales.
