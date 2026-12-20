# Registro de imágenes de OMEGA en GHCR

Las imágenes de OMEGA (el backend y los motores, siempre fijadas por digest) viven en GitHub Container Registry: `ghcr.io/anicolas1985/omega`. Los workflows alojados en GitHub se autentican con el `GITHUB_TOKEN` de cada ejecución, sin credenciales guardadas. El clúster las baja con el secreto de solo lectura `omega-registry`.

"Público" acá significa **alcanzable sin infraestructura propia**, no visible para todo el mundo. El repositorio es privado y la mayoría de las imágenes contienen código del producto, así que quedan privadas (ver la [tabla de visibilidad](#visibilidad-por-imagen)).

## Qué fallaba y por qué

El registro anterior, `omega-registry.home.arpa:5000`, solo se resuelve dentro de la red del laboratorio.

- Los runners alojados de GitHub no resuelven ese nombre.
- El runner propio `omega` (el nodo `behemoth`) estaba fuera de línea, y el runner `ganimede` ya no existe.
- Resultado en `main`:
  - `omega · ci/cd: pruebas y despliegue`: el job `publicar` terminaba con código 2 al verificar el registro del manifiesto contra `OMEGA_REGISTRY`.
  - `omega · ci: contratos de motores offline`: fallaba con `failed to resolve reference "omega-registry.home.arpa:5000/omega/omega-v2-<motor>@sha256:..."`.
  - `omega · imagen: motores adicionales`: grype, osv y nuget pedían «Inicializá las bases en el servidor».

## Diseño

```text
PR a desa  → runners alojados (ubuntu-24.04) → pruebas, job registro (verificar_registro.py) ─┐
                                                   login a GHCR con GITHUB_TOKEN (packages: read)  │ bloquea publicar si falla
merge a desa → job publicar (alojado, packages: write) → build y push a ghcr.io/anicolas1985/omega
                                                   └→ commit del digest en desa → Argo CD (desarrollo)
pass to main → main → Argo CD (producción)
Runner propio omega (nodo del laboratorio): cadena, desplegar, smoke-desa, full-test, carga, resiliencia,
                                            respaldo, omega-bases, y grype y osv en contratos y motores adicionales
```

### Qué corre en runners alojados

`omega-ci-cd` (probar, registro, publicar), `omega-cdxgen-imagen`, `omega-dast-imagen`, `omega-semgrep-imagen`, `omega-base-legacy`, `checkov-equivalence` y los contratos y motores adicionales de todos los motores salvo grype y osv. Cada job declara `permissions` mínimos (`packages: read`, o `packages: write` solo donde publica) y se autentica con la acción local `.github/actions/omega-registry-auth`. Esa acción exige que el registro sea `ghcr.io` y no exporta credenciales.

`OMEGA_REGISTRY` como variable del repositorio es opcional: sin ella se usa `ghcr.io/<dueño del repositorio>/omega`, que es el mismo valor. Si la definís, tiene que estar en `ghcr.io`. El job `registro` comprueba siempre la base `omega:1.5.6` (código legado propio, no figura en el repositorio): resuelve su digest por la etiqueta `1.5.6` en el registro, verifica que no sea legible sin credenciales y falla con un mensaje claro si la etiqueta no está o no se puede leer. La variable opcional `OMEGA_BASE_DIGEST` (digest `sha256:...`) agrega una segunda comprobación de ese digest exacto.

### Qué sigue en el runner propio `omega` y por qué

| Workflow o job | Motivo |
|---|---|
| Cadena, desplegar, smoke-desa | Hablan con el clúster y el Docker del laboratorio. |
| `omega-full-test`, `omega-carga`, `omega-resiliencia`, `omega-respaldo` | Ejercitan el entorno de desa o sus datos. |
| `omega-bases` | Prueba con las bases persistentes de Trivy (DB y Java DB) del nodo. No se pudo acotar con evidencia del repositorio descargarlas dentro de un job alojado. |
| Grype y OSV en `omega-engine-contracts` y `omega-motores-adicionales` | Montan el lote persistente `/var/lib/omega/bases/current`. El tamaño de las bases de OSV no se midió y `bases_osv.py` no está en el repositorio. |

Para moverlos a runners alojados falta (1) medir el tamaño de las bases de OSV y (2) agregar un paso de descarga con red, separado del scanner, que corre sin red (el modelo es `ops/omega/actualizar-bases.sh`). Mientras tanto dependen de que el runner `omega` esté en línea y con las bases inicializadas ([docs/BASES_OFFLINE.md](BASES_OFFLINE.md)). Si no lo están, esos jobs fallan con el mensaje «Inicializá las bases en el servidor».

### Qué hace ahora cada credencial

- **Runners alojados**: `GITHUB_TOKEN` de la ejecución. No hace falta ningún secreto ni variable de Actions con credenciales del registro. Los workflows ya no usan `registry.env`, `REGISTRY_USER` ni `REGISTRY_PASSWORD`.
- **Clúster**: el secreto `omega-registry` (tipo `kubernetes.io/dockerconfigjson`) en los namespaces de OMEGA. El nombre es fijo: la política de admisión solo admite `omega-registry` como `imagePullSecret`. Lo crea `ops/instalar.sh`, que pide `OMEGA_REGISTRY` (host y espacio de nombres, sin `https://`), el usuario y la clave de solo lectura (variables `OMEGA_REGISTRY_READ_USER` y `OMEGA_REGISTRY_READ_PASSWORD`, o por consola). Con GHCR el usuario es tu usuario de GitHub y la clave un PAT clásico con `read:packages`. El secreto se crea solo si falta en `omega-system` o en `omega-exec`; si ya existe con las credenciales del registro viejo, `instalar.sh` no lo reemplaza (ver el paso 7).
- **Archivo `~/.config/omega/registry.env`**: `ops/instalar.sh` lo sigue escribiendo (modo `0600`, fuera del checkout) con `OMEGA_REGISTRY`, `REGISTRY_USER` y `REGISTRY_PASSWORD` de publicación, y además exige esas credenciales y que el usuario sea distinto del de lectura. Ningún workflow lo lee. No hagas `source` de ese archivo: carga también `REGISTRY_USER` y `REGISTRY_PASSWORD` en tu sesión. Para `ops/omega/actualizar-bases.sh` exportá `OMEGA_REGISTRY` a mano. Las credenciales de publicación que guarda ya no se usan para publicar (lo hace `GITHUB_TOKEN`); con GHCR no hay dos cuentas distintas con un mismo PAT, así que el instalador acepta cualquier valor y conviene borrar esas dos líneas del archivo. El instalador sigue así porque no tiene pruebas que cubran cambiarlo.
- **Operador en el nodo**: para correr `actualizar-bases.sh` y los jobs del runner `omega`, el Docker del nodo tiene que poder bajar de GHCR: `docker login ghcr.io` con un PAT de lectura.

### Job `registro` en PRs de forks y Dependabot

En `pull_request` de forks o de Dependabot `GITHUB_TOKEN` no puede leer paquetes privados, así que el job `registro` queda rojo aunque el registro esté bien. No lo marques como check requerido para esos casos (ni en la regla de la rama `desa`, si los aceptás). El job no tiene variable de salto: corre siempre y el que lo ve rojo en un PR externo debe revisar el PR sin confiar en ese check.

## Visibilidad por imagen

La fuente de verdad es [`ops/omega/visibilidad-imagenes.json`](../ops/omega/visibilidad-imagenes.json), que usa `verificar_registro.py`. Paquete = `ghcr.io/anicolas1985/omega/<paquete>`. Hoy todas están privadas.

| Paquete | Qué contiene | Visibilidad por defecto | Publicable | Motivo |
|---|---|---|---|---|
| `omega-backend` | `omega/` y `prueba/repo-demo` | privada | no | Código del producto y fixtures vulnerables. |
| `omega` | Base histórica OMEGA 1.5.6 | privada | no | Código legado propio. |
| `omega-v2-semgrep` | Semgrep con las reglas de `motores/semgrep/*.yml` | privada | no | Reglas propias. |
| `omega-v2-dast` | Arnés DAST y módulos `omega/dast_*.py` | privada | no | Código del producto. |
| `omega-v2-cdxgen` | Node y `@cyclonedx/cdxgen` | privada | sí | Sin código propio. |
| `omega-v2-trivy-offline` | Trivy upstream sin bases de datos | privada | sí | Sin código propio. |
| `omega-v2-grype`, `-osv`, `-checkov`, `-bearer`, `-presidio`, `-scorecard`, `-zizmor`, `-guarddog`, `-nuget`, `-gitleaks`, `-trufflehog` (11) | Derivan de la base `omega:1.5.6` (`TOOLS_IMAGE`): llevan sus módulos en `/opt/secops/app` más `run.py`, `nuget.py` y `bearer_rules.py` | privada | no | Código del producto. |

Solo `omega-v2-cdxgen` y `omega-v2-trivy-offline` pueden hacerse públicas, y solo si el dueño lo decide. Para hacerlo: en GitHub, **Package settings → Danger Zone → Change visibility → Public** en ese paquete, y después poner `"visibilidad": "publica"` para esa imagen en `ops/omega/visibilidad-imagenes.json` (si no, `verificar_registro.py` marca la diferencia). Hacerla pública no es necesario para que la CI funcione.

## Procedimiento manual

El orden importa. **No mergees el PR antes de copiar las imágenes, ajustar los paquetes y crear los secretos de lectura**: al mergear, el commit de manifiestos hace que Argo CD empiece a bajar de GHCR. Hasta que las imágenes existan, el job `registro` del PR queda en rojo y bloquea `publicar`.

Todo se resuelve primero en `desa`; `main` solo se actualiza después, con el flujo `pass to main`.

1. **Herramientas y sesión.** En el nodo del laboratorio, que ve los dos registros, instalá `crane` o `skopeo` y autenticate en ambos. El PAT de GHCR (clásico, con `write:packages` y `read:packages`) se usa solo en esa sesión y por stdin:

   ```bash
   crane auth login omega-registry.home.arpa:5000 -u USUARIO --password-stdin
   read -r -s -p "PAT de GHCR: " PAT; echo
   printf '%s' "$PAT" | crane auth login ghcr.io -u anicolas1985 --password-stdin
   unset PAT
   ```

   Con `skopeo` es `skopeo login --username USUARIO --password-stdin HOST` para cada registro. El script no recibe ni guarda credenciales: usa las de la herramienta.

2. **Simulación.** Muestra el plan sin tocar la red (16 imágenes, 17 con `--base`):

   ```bash
   python3 ops/omega/migrar_registro.py copiar \
     --origen omega-registry.home.arpa:5000/omega \
     --destino ghcr.io/anicolas1985/omega \
     --base sha256:DIGEST_DE_LA_BASE_1_5_6
   ```

   `--base` es opcional: es el digest de `omega:1.5.6` en el registro de origen, que no figura en el repositorio. Con `--herramienta crane` o `--herramienta skopeo` elegís cuál usar (por defecto `auto`).

3. **Copia.** El mismo comando con `--aplicar`. Cada imagen se copia y se comprueba que el digest en el destino sea idéntico al del origen. Con `--base`, además de `omega@sha256:...` deja la etiqueta `omega:1.5.6` en el destino apuntando al mismo digest (crane `copy`, o skopeo `copy --all --preserve-digests`) y verifica que coincide. Esa etiqueta es la que exige el job `registro`.

   ```bash
   python3 ops/omega/migrar_registro.py copiar \
     --origen omega-registry.home.arpa:5000/omega \
     --destino ghcr.io/anicolas1985/omega \
     --base sha256:DIGEST_DE_LA_BASE_1_5_6 --aplicar
   ```

4. **Paquetes en GitHub.** Por cada paquete, en **Package settings**: enlazalo al repositorio `anicolas1985/omega` y, en **Manage Actions access**, agregá el repositorio con rol **Write**. Todos los paquetes lo necesitan porque algún workflow los publica: `omega-backend` (`publicar`), `omega` (`omega-base-legacy`), `omega-v2-cdxgen`, `omega-v2-dast`, `omega-v2-semgrep`, `omega-v2-trivy-offline` (`omega-bases`) y los 11 derivados de la base (`omega-motores-adicionales`). Los jobs que solo leen usan `packages: read`. La visibilidad queda privada salvo decisión (ver la tabla).

5. **Variables (opcional).** En Settings → Secrets and variables → Actions → Variables: `OMEGA_REGISTRY=ghcr.io/anicolas1985/omega` (no es obligatoria, es el valor por defecto) y `OMEGA_BASE_DIGEST=sha256:...` para que el job `registro` compruebe además ese digest exacto de la base (la etiqueta `1.5.6` se verifica siempre).

6. **Verificación.** Corré localmente, o esperá al job `registro` del PR hasta que quede verde. Verifica que cada imagen por digest existe y que su visibilidad coincide con el JSON:

   ```bash
   export REGISTRY_USER=anicolas1985
   read -r -s -p "PAT de lectura: " REGISTRY_PASSWORD; echo; export REGISTRY_PASSWORD
   python3 ops/omega/verificar_registro.py --registro ghcr.io/anicolas1985/omega --base sha256:DIGEST_DE_LA_BASE_1_5_6
   unset REGISTRY_PASSWORD
   ```

   Alternativa sin variable: `printf '%s' "$PAT" | python3 ops/omega/verificar_registro.py --usuario anicolas1985 --token-stdin`. Con `--json` la salida es JSON y con `--sin-credenciales` solo hace la parte anónima (no distingue privada de ausente). Códigos de salida: 0 todo bien, 1 errores de contenido, 2 uso o configuración inválida.

7. **Secretos de lectura en el clúster, antes de mergear.** Creá `omega-registry` con un PAT de solo lectura (`read:packages`). `ops/instalar.sh` lo hace en `omega-system` y `omega-exec`, pero solo si falta en alguno; los secretos viejos hay que borrarlos primero (los de desa, `omega-system-desa` y `omega-exec-desa`, se crearon a mano a partir de los de producción, ver [ops/desa/README.md](../ops/desa/README.md), y también hay que reemplazarlos):

   ```bash
   for ns in omega-system omega-exec omega-system-desa omega-exec-desa; do
     kubectl -n "$ns" delete secret omega-registry --ignore-not-found
   done
   OMEGA_REGISTRY=ghcr.io/anicolas1985/omega \
   OMEGA_REGISTRY_READ_USER=anicolas1985 ops/instalar.sh   # pide la clave de lectura por consola
   ```

   `instalar.sh` es el instalador completo (pide también la contraseña de `admin` y los demás datos). Si preferís no correrlo entero, el secreto equivale a un `kubectl create secret docker-registry omega-registry --docker-server=ghcr.io --docker-username=... --docker-password=...` en cada namespace, incluidos los `-desa`. `ops/instalar.sh` solo crea el secreto en `omega-system` y `omega-exec`; en los `-desa` hay que crearlo con ese comando.

8. **Merge a `desa`.** Recién ahora mergeá el PR. Argo CD empieza a bajar de GHCR.

9. **Pasar a `main`** con el flujo `pass to main`. No toques `main` a mano. Producción usa `omega-system` y `omega-exec`, que ya tienen el secreto del paso 7.

## Seguridad

- **Qué viaja a GHCR**: las 17 imágenes de la tabla. **Qué no**: nada que no esté ya en esas imágenes. Los fixtures vulnerables de `prueba/repo-demo` y el código privado están dentro de `omega-backend` y de las imágenes derivadas de la base, por eso van privadas y no deben hacerse públicas.
- `GITHUB_TOKEN` lee paquetes privados solo si el paquete está enlazado al repositorio o tiene acceso de Actions (paso 4), y escribe solo con rol Write.
- Los pull requests desde forks no reciben el token con permisos de paquetes: el job `registro` y los que bajan imágenes privadas no funcionan en esos PR, y es lo esperado.
- Los PAT de los pasos 1 y 7 se usan solo en la sesión o en el secreto del clúster. No se guardan en Git ni en secretos de Actions. El de lectura del clúster tiene `read:packages` y nada más.
- El runner `omega` no ejecuta jobs de pull request.
- Las acciones de los workflows siguen fijadas por SHA y los jobs declaran `permissions` mínimos.

## Rollback

Los digests no cambian en ningún sentido: copiar y reescribir solo cambian el prefijo del registro. Las imágenes copiadas **no se borran** del registro interno.

Para volver al registro interno:

1. Simulá y aplicá la reescritura inversa de manifiestos y política (después regenerá el overlay de desa con `python3 ops/desa/generar-overlay-desa.py`, que necesita `kustomize`):

   ```bash
   python3 ops/omega/migrar_registro.py reescribir \
     --origen ghcr.io/anicolas1985/omega \
     --destino omega-registry.home.arpa:5000/omega
   python3 ops/omega/migrar_registro.py reescribir \
     --origen ghcr.io/anicolas1985/omega \
     --destino omega-registry.home.arpa:5000/omega --aplicar
   ```

   `reescribir` solo toca `deployment.yaml` del backend, la kustomization corporativa y las políticas `job-admission.yaml` y `bases-admission.yaml`. No toca el placeholder de `omega/config.py`, `omega/engines.py` ni los locks.
2. O bien `git revert` del commit de manifiestos y política.
3. Recreá `omega-registry` con las credenciales del registro interno (paso 7, con el host y usuario viejos).
4. Los workflows alojados no resuelven el registro interno: mientras dure el rollback, la CI que depende de él solo corre en el runner `omega`, que tiene que estar en línea.

Si hay que copiar de vuelta imágenes que solo existen en GHCR, usá `copiar` con `--origen` y `--destino` invertidos.

## Qué se probó y qué no

Sin Docker ni acceso a los registros en el entorno donde se implementó.

- **Probado**: pruebas unitarias; un servidor HTTP simulado y el binario `registry` local para `verificar_registro.py` y `migrar_registro.py`; `actionlint` en los workflows; `kustomize build` de los overlays; la política de admisión CEL con `tests/politica_admision.py`.
- **Sin probar**: la ejecución real de los workflows, el push a GHCR, el pull en el clúster y los permisos de `GITHUB_TOKEN` sobre paquetes preexistentes (el paso 4 existe por eso). El job `publicar` en runner alojado asume `kubectl` preinstalado (lo usa `generar-overlay-desa.py`) y `buildx imagetools`.
