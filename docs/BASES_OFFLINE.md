# Bases offline en el servidor de desarrollo

Trivy (DB y Java DB), Grype y OSV leen un lote persistente. Solo el operador descarga las bases. Los scanners siguen sin salida de red, sin credenciales y sin copiar la base en cada Pod. Cambiar el lote no requiere construir imágenes, hacer commits, reiniciar el Worker ni desplegar OMEGA.

## Instalación inicial

Este procedimiento apunta al nodo del laboratorio que aloja Docker, el runner y Kubernetes de **desa**. Usá un sistema de archivos con espacio para el lote actual, el nuevo y el anterior. La capacidad declarada de 16 GiB del PV local no limita el consumo real del directorio. El administrador debe vigilar el espacio y retirar lotes obsoletos cuando ya no los use ningún Job.

1. Desplegá la política de admisión y el Worker actualizados en desa. Las imágenes fijadas anteriormente aún incluyen bases y permiten la transición sin PVC.
2. En un checkout confiable de desa, como operador del nodo con acceso a GHCR (PAT clásico con `read:packages`; las imágenes son privadas), prepará el directorio y publicá el primer lote.

```bash
sudo install -d -o "$(id -un)" -g "$(id -gn)" -m 0755 /var/lib/omega/bases
# No hagas `source` de ~/.config/omega/registry.env: además de OMEGA_REGISTRY carga REGISTRY_USER y
# REGISTRY_PASSWORD (credenciales de publicación que dejó ops/instalar.sh) en tu sesión.
export OMEGA_REGISTRY=ghcr.io/anicolas1985/omega
read -r -s -p "PAT de lectura (read:packages): " PAT; echo
printf '%s' "$PAT" | docker login ghcr.io -u TU_USUARIO_GITHUB --password-stdin
unset PAT
bash ops/omega/actualizar-bases.sh
```

3. Comprobá el contexto de Kubernetes y el valor de la etiqueta del nodo. Sustituí `NODO_OMEGA` en una copia de `ops/omega/bases-local.yaml` por ese valor. El PV local y su PVC se instalan una sola vez, después de generar el lote. Revisá el manifiesto antes de aplicar.

```bash
kubectl config current-context
kubectl get nodes -L kubernetes.io/hostname
kubectl apply -f bases-local-configurado.yaml
kubectl -n omega-exec-desa get pvc omega-bases-offline
bash ops/omega/actualizar-bases.sh --informar
```

4. Comprobá que el PVC esté en estado `Bound` y ejecutá el Full Test. Verificá los montajes de solo lectura de los Jobs. Si el PVC existe pero no está disponible, el Worker interrumpe el motor afectado. Si el PVC aún no existe, el Worker conserva la ejecución histórica. **Activá el PVC antes de promover imágenes sin bases**. El ejecutor Docker independiente y otros nodos requieren mantener los digests históricos hasta contar con sus propias bases.

## Fecha y antigüedad en Ajustes

En **Ajustes → Servicio → Bases SCA**, OMEGA muestra la antigüedad del lote que el servidor confirmó y su fecha de generación en horario argentino. El indicador mide el tiempo transcurrido desde que comenzó la preparación del lote. Los proveedores pueden haber publicado el contenido de cada base antes de esa fecha.

El operador necesita leer el PVC en `omega-exec-desa` y crear o actualizar el ConfigMap `omega-lote-offline` en `omega-system-desa`. El Core solo recibe la fecha UTC como archivo de lectura. Kubernetes puede demorar unos minutos en proyectar el cambio. Volvé a abrir Ajustes para consultar la antigüedad actualizada.

Después de instalar el PVC, revertir el lote o recuperar una notificación fallida, ejecutá `bash ops/omega/actualizar-bases.sh --informar` desde el checkout. Esta opción informa la fecha del enlace activo sin descargar datos. Si la fecha falta, no es válida o corresponde al futuro, Ajustes indica que no hay fecha confirmada.

## Actualización desde Ajustes (un click)

En **Ajustes → Priorización y servicio → Bases SCA** cada base tiene su botón: **Actualizar Trivy**, **Actualizar Grype** y **Actualizar OSV**. El Core solo registra el pedido (auditado como `ajustes.bases`). El Worker lo ejecuta en `omega-exec` con Jobs que fija la política `omega-worker-bases-jobs` (`infra/k8s/omega-exec/bases-admission.yaml`):

1. **preparar** (imagen del backend, sin red): crea `nuevo/<pedido>/<motor>` en el volumen de bases.
2. **bajar** (imagen del motor, comando fijo): descarga la base en esa carpeta y no ve nada más del volumen. Es el único Job con salida de red, y solo a los hosts de su proveedor (`omega-bases-egress`, `omega/bases.py::HOSTS`).
3. **activar** (imagen del backend, sin red): comprueba que la descarga esté completa y sin enlaces simbólicos, arma un lote nuevo (las otras dos bases por enlace duro desde el lote activo), escribe `SHA256SUMS` y cambia `current` de forma atómica. Conserva los tres últimos lotes.

Si un paso falla, `current` no cambia y Ajustes muestra el motivo. Hay una sola actualización a la vez. Los scanners siguen sin red y montan su base en solo lectura. La fecha del lote nuevo la registra el Worker; Ajustes muestra la más reciente entre esa y la del ConfigMap del operador.

**Preparación única en el servidor.** Los Jobs corren con UID y GID 10001, así que el directorio del volumen tiene que aceptar escrituras de ese grupo:

```bash
sudo chgrp -R 10001 /var/lib/omega/bases
sudo chmod -R g+rwX /var/lib/omega/bases
sudo find /var/lib/omega/bases -type d -exec chmod g+s {} +
```

Si un proveedor cambia el host de descarga, el Job de bajar falla por red: el registro del Job lo dice y hay que agregar el host en `omega/bases.py::HOSTS` y en `bases-egress-policy.yaml`.

## Actualización manual

Desde el mismo nodo, con el registro configurado y el contexto correcto de Kubernetes, ejecutá `bash ops/omega/actualizar-bases.sh`. Se usan las imágenes fijadas por digest en el checkout. El proceso adquiere un bloqueo exclusivo, descarga a un lote nuevo y prueba sin red un SBOM sintético en Trivy y el repositorio de muestra en Grype y OSV. Una vez que pasan las pruebas, el script verifica el PVC de desa, limpia la fecha anterior, cambia el enlace `current` de forma atómica e informa la fecha nueva. Si el último aviso falla, el lote nuevo sigue activo. Reintentá con `--informar`. Los montajes existentes conservan su lote. Para que todos los motores de una misma evaluación usen el mismo lote, actualizá fuera de las evaluaciones activas.

Cada lote conserva la fecha UTC en su nombre, las imágenes utilizadas en `images.json` y las sumas locales en `SHA256SUMS`. Estas sumas detectan cambios posteriores, sin autenticar al proveedor. Para verificar y revertir, elegí un lote anterior válido en el mismo directorio y, sin actualizaciones en curso, ejecutá lo siguiente.

```bash
(cd /var/lib/omega/bases &&
  (cd "$LOTE_ANTERIOR" && sha256sum -c SHA256SUMS) &&
  ln -s "$LOTE_ANTERIOR" rollback.link && mv -Tf rollback.link current) &&
  bash ops/omega/actualizar-bases.sh --informar
```

Las bases envejecen. Los análisis pueden omitir vulnerabilidades recientes y algunos motores rechazan bases demasiado antiguas. La fecha del lock de Trivy identifica la imagen, no el lote instalado.

## Imágenes y CI

Las imágenes están en GHCR (`ghcr.io/anicolas1985/omega`, ver [MIGRAR_REGISTRO.md](MIGRAR_REGISTRO.md)). El operador se autentica con un PAT de lectura, como en el paso 2. `actualizar-bases.sh` toma `OMEGA_REGISTRY` del entorno: exportalo como arriba en vez de cargar `registry.env`, que ningún workflow lee y que guarda también `REGISTRY_USER` y `REGISTRY_PASSWORD`.

Los workflows alojados (`ubuntu-24.04`) se autentican con `GITHUB_TOKEN` y no descargan bases por sí mismos. Los jobs que dependen del lote persistente del nodo siguen en el runner `omega`: `omega-bases` (smoke con las bases de Trivy) y Grype y OSV en `omega-engine-contracts` y `omega-motores-adicionales`. Si el lote no está inicializado, fallan con «Inicializá las bases en el servidor». Para pasarlos a runners alojados hay que medir el tamaño de las bases de OSV y agregar un paso de descarga con red, separado del scanner, que corre sin red.

`omega-bases.yml` solo construye el binario de Trivy bajo solicitud manual y comprueba su lectura de la base local. Los builds de Grype y OSV también usan la base local para probar el motor sin empaquetarla. Los workflows de imágenes entregan digests para revisión. El CI habitual usa la base del nodo si está instalada y admite las imágenes históricas durante la migración. Ningún workflow de imágenes o despliegue actualiza las bases.
