# OMEGA PoC local con Argo CD sobre k3d

**Estado:** manifiestos y procedimientos preparados para ejecutar en Ganimede. **No se instalaron componentes ni se modificó el servidor desde esta rama.**

## Contexto confirmado

- Docker Engine 29.9.3; Docker Compose v5.7.1.
- Contenedores `k3d-security-lab-server-0` y `k3d-security-lab-serverlb` activos. Esto **no comprueba** que el API de Kubernetes responda ni que el nodo esté Ready.
- `docker ps` no muestra el contenedor Compose de OMEGA; los Pods de k3d **no** aparecen listados individualmente allí.
- El repositorio `anicolas1985/omega` es **privado** y la imagen GHCR puede requerir autenticación. Argo CD necesita credenciales de **lectura Git**, y Kubernetes puede necesitar **imagePullSecret** distinto.
- El despliegue Kubernetes usa **OMEGA v1.5.6** como línea base GitOps, **no el OMEGA v2 modular**, que sigue en desarrollo.

## Recuperación de kubeconfig en Ganimede (corrección validada)

Si k3d detecta `security-lab` pero `kubectl config get-contexts` está vacío, integrar el archivo de configuración con **ambas** opciones:

```bash
k3d kubeconfig merge security-lab --kubeconfig-merge-default --kubeconfig-switch-context
kubectl --context k3d-security-lab get nodes -o wide
```

En Ganimede se comprobó que el nodo `k3d-security-lab-server-0` estaba `Ready` luego de este comando. No recrear el clúster. Si ese contexto ya funciona, instalar Argo CD directamente, sin ejecutar otra vez el bootstrap de dependencias.

## Paso 0. Verificar clúster y recursos, sin mutaciones

```bash
kubectl config get-contexts
kubectl --context k3d-security-lab get nodes -o wide
kubectl --context k3d-security-lab get pods -A
kubectl --context k3d-security-lab get storageclass
kubectl --context k3d-security-lab get namespace argocd omega-poc --ignore-not-found
```

Si `kubectl` no está disponible, o `k3d-security-lab` no es un contexto accesible, detenerse. Si `local-path` no existe, **no sincronizar** la aplicación OMEGA hasta ajustar el PVC.

## Paso 1. Instalar Argo CD 3.6.2

Se usa el manifiesto oficial de la versión fijada, modo **no HA**, sin crear un clúster Kubernetes adicional. Argo CD crea recursos de alcance cluster (CRDs/RBAC); este es el único paso con ese alcance.

```bash
kubectl --context k3d-security-lab create namespace argocd --dry-run=client -o yaml | kubectl --context k3d-security-lab apply -f -
kubectl --context k3d-security-lab -n argocd apply --server-side --force-conflicts -f https://raw.githubusercontent.com/argoproj/argo-cd/v3.6.2/manifests/install.yaml
kubectl --context k3d-security-lab -n argocd rollout status deployment/argocd-server --timeout=600s
kubectl --context k3d-security-lab -n argocd rollout status deployment/argocd-repo-server --timeout=600s
kubectl --context k3d-security-lab -n argocd get pods
```

Alternativamente, desde un checkout autenticado de esta rama:

```bash
bash ops/k3d/instalar-argocd.sh
```

**Acceso local** (mantener una terminal abierta):

```bash
kubectl --context k3d-security-lab -n argocd port-forward --address 127.0.0.1 svc/argocd-server 8081:443
```

Abrir `https://127.0.0.1:8081` desde la máquina Ganimede (o túnel SSH apropiado). Credenciales iniciales: usuario `admin`, contraseña desde:

```bash
kubectl --context k3d-security-lab -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d; echo
```

Cambiar la contraseña inicial, no compartirla por chat y retirar el Secret temporal después de configurar acceso seguro.

## Paso 2. Habilitar Git privado y GHCR

**Corrección del configurador (22/11/2026):** el primer script abría `/dev/tty` como `r+` y fallaba con `io.UnsupportedOperation: File or stream is not seekable`. El configurador ahora utiliza `emitir-secreto.py`, invocado como archivo Python separado, con prompts por terminal y salida JSON canalizada a `kubectl`. Para una instalación local que tenga el ZIP anterior, descargar el parche `OMEGA_PoC_Parche_Credenciales.zip`, ejecutar `unzip -o` desde `~/Downloads` y volver a ejecutar el configurador; **no reinstalar Argo CD ni regenerar tokens**. Probado con CLI Kubernetes simulada y terminal pseudo-TTY; no probado aún contra el clúster real Ganimede.


Para sincronizar manifiestos de un repositorio **privado**, registrar un acceso read-only en Argo CD. Para descargar una imagen GHCR **privada**, registrar un `imagePullSecret` en `omega-poc`. No copiar PATs a los archivos del repositorio.

Desde un checkout **autenticado** de `feature/omega-gitops-k3d`:

```bash
bash ops/k3d/configurar-acceso-privado.sh
```

Solicita de manera local:
- Usuario y token GitHub con **Contents: Read** sobre `anicolas1985/omega` para Argo CD.
- Usuario y token para GHCR (PAT classic con `read:packages` para paquetes privados).

**Ningún token debe enviarse al asistente.** Estos valores quedarán como Secrets de Kubernetes; su seguridad depende de los controles del clúster y acceso al nodo. Usar tokens de mínima vigencia y permisos, rotarlos cuando termine la PoC.

## Paso 3. Registrar la Application (NO inicia el despliegue)

```bash
kubectl --context k3d-security-lab apply -f ops/k3d/omega-poc-application.yaml
kubectl --context k3d-security-lab -n argocd get appprojects omega-poc
kubectl --context k3d-security-lab -n argocd get applications omega-poc
```

El `AppProject` limita la fuente al repositorio de OMEGA y el destino a `omega-poc`. La Application está configurada con `targetRevision: feature/omega-gitops-k3d`, para no depender de mergear primero en `main`.

**La sincronización es manual.** Antes de presionar `Sync` en la UI, confirmar:
- `local-path` disponible y espacio libre (PVC 15 Gi).
- Recursos del nodo para `1Gi` de memoria solicitada y hasta `6Gi` de límite.
- Secret `omega-ghcr` existente.
- Aplicación Argo CD con origen Git autorizado.

Una vez sincronizado:

```bash
kubectl --context k3d-security-lab -n omega-poc get deploy,pods,svc,pvc
kubectl --context k3d-security-lab -n omega-poc port-forward --address 127.0.0.1 svc/omega 8080:8080
```

Acceder a `http://127.0.0.1:8080` desde Ganimede, **solo con acceso local**. Si ese puerto ya está ocupado, cambiar el puerto local a `18080:8080`.

## Límites de esta PoC

- Los datos de `omega-datos` en Kubernetes están aislados de Docker Compose. No se migraron tokens, repositorios ni informes previos.
- En k3d, el `local-path` suele residir dentro del contenedor del nodo; un clúster recreado puede perder sus datos. Respaldar o montar almacenamiento externo si se pretende preservarlos.
- `omega` (1.5.6) es **una aplicación baseline** para validar Argo CD; no incluye el rediseño v2, ni contenedores independientes para cada motor.
- La aplicación queda **sin Ingress** y con solo una réplica. No habilitar exposición pública sin SSO/RBAC apropiados.
- No desmantelar nada en Docker Compose ni en Kubernetes existente. Las acciones de limpieza deben revisarse explícitamente.
- El paso a EKS deberá reemplazar `local-path` por almacenamiento apropiado y ajustar identidad, RBAC, secreto/credenciales y política de sincronización.

## Referencias

- https://argo-cd.readthedocs.io/en/stable/getting_started/
- https://github.com/argoproj/argo-cd/releases/tag/v3.6.2
- https://k3d.io/
- https://docs.k3s.io/add-ons/storage
