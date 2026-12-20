# Registro de imágenes de OMEGA en GHCR

Las imágenes de OMEGA (el backend y los motores, siempre fijadas por digest) viven en GitHub Container Registry: `ghcr.io/anicolas1985/omega`. Los workflows alojados en GitHub se autentican con el `GITHUB_TOKEN` de cada ejecución, sin credenciales guardadas. El clúster las baja con el secreto de solo lectura `omega-registry`.

De momento los paquetes se publican como **públicos** para avanzar rápido: así el clúster, el nodo y los runners los bajan sin credenciales de lectura. Ojo: varias imágenes contienen código del producto (ver [visibilidad](#visibilidad)).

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
PR a desa  → runners alojados (ubuntu-24.04) → pruebas, job registro (docker manifest inspect) ─┐
                                                   login a GHCR con GITHUB_TOKEN (packages: read)  │ bloquea publicar si falla
merge a desa → job publicar (alojado, packages: write) → build y push a ghcr.io/anicolas1985/omega
                                                   └→ commit del digest en desa → Argo CD (desarrollo)
pass to main → main → Argo CD (producción)
Runner propio omega (nodo del laboratorio): cadena, desplegar, smoke-desa, full-test, carga, resiliencia,
                                            respaldo, omega-bases
```

### Qué corre en runners alojados

`omega-ci-cd` (probar, registro, publicar), `omega-cdxgen-imagen`, `omega-dast-imagen`, `omega-semgrep-imagen`, `omega-base-legacy`, `checkov-equivalence` y los contratos y motores adicionales de los 11 motores (grype y osv incluidos). Cada job declara `permissions` mínimos (`packages: read`, o `packages: write` solo donde publica) y se autentica con la acción local `.github/actions/omega-registry-auth`. Esa acción exige que el registro sea `ghcr.io` y no exporta credenciales.

`OMEGA_REGISTRY` como variable del repositorio es opcional: sin ella se usa `ghcr.io/<dueño del repositorio>/omega`, que es el mismo valor. Si la definís, tiene que estar en `ghcr.io`. El job `registro` comprueba siempre la base `omega:1.5.6` (código legado propio, no figura en el repositorio): resuelve su digest por la etiqueta `1.5.6` en el registro, verifica que no sea legible sin credenciales y falla con un mensaje claro si la etiqueta no está o no se puede leer. La variable opcional `OMEGA_BASE_DIGEST` (digest `sha256:...`) agrega una segunda comprobación de ese digest exacto.

### Qué sigue en el runner propio `omega` y por qué

| Workflow o job | Motivo |
|---|---|
| Cadena, desplegar, smoke-desa | Hablan con el clúster y el Docker del laboratorio. |
| `omega-full-test`, `omega-carga`, `omega-resiliencia`, `omega-respaldo` | Ejercitan el entorno de desa o sus datos. |
| `omega-bases` | Prueba con las bases persistentes de Trivy (DB y Java DB) del nodo. |

Grype y OSV ya no dependen del servidor en la CI: `ops/omega/bases-temporales.sh` baja su base dentro del job (único paso con red) y el escáner sigue corriendo sin red. El tamaño de la base de OSV no se midió: si el runner se queda sin disco, ese job falla.

### Qué hace ahora cada credencial

- **Runners alojados**: `GITHUB_TOKEN` de la ejecución. No hace falta ningún secreto ni variable de Actions con credenciales del registro. Los workflows ya no usan `registry.env`, `REGISTRY_USER` ni `REGISTRY_PASSWORD`.
- **Clúster**: el secreto `omega-registry` (tipo `kubernetes.io/dockerconfigjson`) en los namespaces de OMEGA. El nombre es fijo: la política de admisión solo admite `omega-registry` como `imagePullSecret`. Lo crea `ops/instalar.sh`, que pide `OMEGA_REGISTRY` (host y espacio de nombres, sin `https://`), el usuario y la clave de solo lectura (variables `OMEGA_REGISTRY_READ_USER` y `OMEGA_REGISTRY_READ_PASSWORD`, o por consola). Con GHCR el usuario es tu usuario de GitHub y la clave un PAT clásico con `read:packages`. El secreto se crea solo si falta en `omega-system` o en `omega-exec`; si ya existe con las credenciales del registro viejo, `instalar.sh` no lo reemplaza (ver el paso 5).
- **Archivo `~/.config/omega/registry.env`**: `ops/instalar.sh` lo sigue escribiendo (modo `0600`, fuera del checkout) con `OMEGA_REGISTRY`, `REGISTRY_USER` y `REGISTRY_PASSWORD` de publicación, y además exige esas credenciales y que el usuario sea distinto del de lectura. Ningún workflow lo lee. No hagas `source` de ese archivo: carga también `REGISTRY_USER` y `REGISTRY_PASSWORD` en tu sesión. Para `ops/omega/actualizar-bases.sh` exportá `OMEGA_REGISTRY` a mano. Las credenciales de publicación que guarda ya no se usan para publicar (lo hace `GITHUB_TOKEN`); con GHCR no hay dos cuentas distintas con un mismo PAT, así que el instalador acepta cualquier valor y conviene borrar esas dos líneas del archivo. El instalador sigue así porque no tiene pruebas que cubran cambiarlo.
- **Operador en el nodo**: para correr `actualizar-bases.sh` y los jobs del runner `omega`, el Docker del nodo tiene que poder bajar de GHCR: `docker login ghcr.io` con un PAT de lectura.

### Job `registro` en PRs de forks y Dependabot

En `pull_request` de forks o de Dependabot `GITHUB_TOKEN` no puede leer paquetes privados, así que el job `registro` queda rojo aunque el registro esté bien. No lo marques como check requerido para esos casos (ni en la regla de la rama `desa`, si los aceptás). El job no tiene variable de salto: corre siempre y el que lo ve rojo en un PR externo debe revisar el PR sin confiar en ese check.

## Visibilidad

Decisión del 20/12/2026: **todas públicas de momento**, para no depender de PAT de lectura ni del acceso de Actions por paquete. Se cambia a mano en GitHub, paquete por paquete: **Package settings → Danger Zone → Change visibility → Public**. El código no controla la visibilidad: el job `registro` solo comprueba que cada imagen exista.

Qué queda expuesto al hacerlas públicas: `omega-backend` (código de `omega/` y fixtures vulnerables de `prueba/repo-demo`), la base `omega:1.5.6` y los 11 motores derivados (código legado en `/opt/secops/app`), `omega-v2-semgrep` (reglas propias) y `omega-v2-dast` (arnés). `omega-v2-cdxgen` y `omega-v2-trivy-offline` no tienen código propio. Para volver a privado: misma pantalla, **Private**, y recrear el secreto de lectura del clúster (paso 5).

## Procedimiento para dejar todo en GHCR

El orden importa: al mergear, Argo CD empieza a bajar de GHCR. Todo se resuelve en `desa`; `main` llega después con `pass to main`.

1. **Base 1.5.6.** En Actions, correr a mano **omega · imagen: base histórica omega:1.5.6** sobre la rama del PR. La construye desde el commit fijo del archivo y la publica como `omega:1.5.6`. Su digest es nuevo (apt/pip/npm resuelven al construir).
2. **Motores adicionales.** Correr a mano **omega · imagen: motores adicionales** sobre la misma rama. Reconstruye los 11 motores sobre esa base (grype y osv bajan su base en el job), los prueba sin red, los publica y el job `registrar` commitea los digests nuevos en `omega/extended_lock.json` de esa rama.
3. **El resto, copiado por digest.** En el nodo del laboratorio, que ve los dos registros, con `crane` o `skopeo` autenticados en ambos (PAT clásico con `write:packages`, solo en esa sesión):

   ```bash
   crane auth login omega-registry.home.arpa:5000 -u USUARIO --password-stdin
   read -r -s -p "PAT de GHCR: " PAT; echo
   printf '%s' "$PAT" | crane auth login ghcr.io -u anicolas1985 --password-stdin
   unset PAT
   python3 ops/omega/migrar_registro.py copiar --origen omega-registry.home.arpa:5000/omega \
     --destino ghcr.io/anicolas1985/omega            # simulación
   python3 ops/omega/migrar_registro.py copiar --origen omega-registry.home.arpa:5000/omega \
     --destino ghcr.io/anicolas1985/omega --aplicar
   ```

   Copia `omega-backend`, `omega-v2-cdxgen`, `-semgrep`, `-dast` y `-trivy-offline` con el mismo digest. Las que ya están en GHCR (los motores del paso 2) las saltea.
4. **Visibilidad y escritura.** Pasar cada paquete a público (ver [Visibilidad](#visibilidad)). En los cinco copiados en el paso 3 (no los creó un workflow), además: **Package settings → Manage Actions access → agregar `anicolas1985/omega` con rol Write**, para que `publicar` y los workflows de imagen puedan volver a publicarlos.
5. **Secreto del clúster.** La política de admisión exige el `imagePullSecret` `omega-registry`. Recrearlo apuntando a `ghcr.io` (usuario de GitHub y un PAT con `read:packages`; con paquetes públicos alcanza con que sea válido):

   ```bash
   for ns in omega-system omega-exec omega-system-desa omega-exec-desa; do
     kubectl -n "$ns" delete secret omega-registry --ignore-not-found
     kubectl -n "$ns" create secret docker-registry omega-registry --docker-server=ghcr.io \
       --docker-username=anicolas1985 --docker-password="$PAT_LECTURA"
   done
   ```

6. **Verificación.** El job `registro` del PR queda en verde cuando existen todas las imágenes que fija el repositorio y `omega:1.5.6`. A mano: `python3 ops/omega/migrar_registro.py listar --origen ghcr.io/anicolas1985/omega | xargs -n1 docker manifest inspect >/dev/null`.
7. **Merge a `desa`**, bases offline en el servidor ([BASES_OFFLINE.md](BASES_OFFLINE.md)) y Full Test. Después, `pass to main`.

## Seguridad

- **Qué viaja a GHCR**: las 17 imágenes. Mientras sean públicas, cualquiera puede bajar el código que contienen (ver [Visibilidad](#visibilidad)).
- `GITHUB_TOKEN` escribe en un paquete solo si lo creó un workflow de este repositorio o el paquete le da rol Write en **Manage Actions access**.
- Los pull requests desde forks no reciben el token con permisos de paquetes: el job `registro` y los que bajan imágenes privadas no funcionan en esos PR, y es lo esperado.
- Los PAT de los pasos 3 y 5 se usan solo en la sesión o en el secreto del clúster. No se guardan en Git ni en secretos de Actions. El de lectura del clúster tiene `read:packages` y nada más.
- El runner `omega` no ejecuta jobs de pull request.
- Las acciones de los workflows siguen fijadas por SHA y los jobs declaran `permissions` mínimos.

## Rollback

Copiar y reescribir no cambian digests; la base 1.5.6 y los 11 motores reconstruidos sí tienen digests nuevos, que solo existen en GHCR. Las imágenes copiadas **no se borran** del registro interno.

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
3. Recreá `omega-registry` con las credenciales del registro interno (paso 5, con el host y usuario viejos).
4. Los workflows alojados no resuelven el registro interno: mientras dure el rollback, la CI que depende de él solo corre en el runner `omega`, que tiene que estar en línea.

Si hay que copiar de vuelta imágenes que solo existen en GHCR, usá `copiar` con `--origen` y `--destino` invertidos.

## Qué se probó y qué no

Sin Docker ni acceso a los registros en el entorno donde se implementó.

- **Probado**: pruebas unitarias; el binario `registry` local para `migrar_registro.py`; `actionlint` en los workflows; `kustomize build` de los overlays; la política de admisión CEL con `tests/politica_admision.py`.
- **Sin probar**: la ejecución real de los workflows, el push a GHCR, el pull en el clúster y los permisos de `GITHUB_TOKEN` sobre paquetes copiados (la parte de escritura del paso 4 existe por eso). El job `publicar` en runner alojado asume `kubectl` preinstalado (lo usa `generar-overlay-desa.py`) y `buildx imagetools`.
