# Registro OCI local de OMEGA

OMEGA construye su imagen de backend en el servidor que aloja OMEGA. GitHub Actions ejecuta las validaciones de pull request en runners alojados. Después de integrar cambios a `desa`, el job de publicación corre en el runner `self-hosted` con etiqueta `omega`, construye la imagen, la publica en el registro OCI privado y deja el digest en `desa` con un commit. Desarrollo lo despliega primero; producción lo recibe cuando `desa` pasa a `main` con pass to main. En `main` nunca se construye una imagen. Argo CD aplica ese digest desde Git.

```text
PR a desa → CI alojada (validaciones)
merge a desa → runner OMEGA en el servidor → build → registro OCI privado
                                                   └→ commit del digest en desa → Argo CD (desarrollo)
pass to main → main → Argo CD (producción)
```

## Requisitos del registro

- Debe ser accesible por DNS/IP y puerto desde el servidor de OMEGA y desde todos los nodos Kubernetes.
- Usar HTTPS con certificado confiable para el sistema operativo y el runtime de contenedores de cada nodo.
- Crear el namespace `omega` y credenciales separadas: publicación con escritura para Actions, lectura para Kubernetes.
- Configurar almacenamiento persistente y respaldos. Mantener los digests aprobados para permitir rollbacks.
- Configurar `OMEGA_REGISTRY` como `host:puerto/namespace`, por ejemplo `registry.servidor.example:5000/omega`, sin `https://`.

No usar `localhost` o `127.0.0.1` como host del registro: los nodos resuelven esos nombres hacia sí mismos y no necesariamente hacia el servidor del runner.

## Configuración del servidor

Ejecutar `ops/instalar.sh` con el mismo usuario Linux que ejecuta el runner `omega`. El instalador guarda el endpoint y la cuenta de publicación en `~/.config/omega/registry.env`, fuera del checkout y con modo `0600`. La cuenta de solo lectura se guarda como `imagePullSecret` de Kubernetes. No hace falta cargar el endpoint ni las credenciales del registro en Settings → Secrets and variables → Actions.

El runner `omega` debe tener Docker disponible, acceso de escritura al registro y permisos GitHub mínimos para abrir PRs GitOps. Restringirlo a este repositorio y evitar ejecutar jobs de pull request en él. Las pruebas de pull request siguen en runners alojados. Proteger `main` y requerir revisiones antes del merge.

La publicación usa un tag candidato ligado al SHA de Git, obtiene el digest del registro y lo commitea en `desa`, en `infra/k8s/omega-system/deployment.yaml` y en el overlay regenerado `infra/overlays/desa/omega-desa.yaml`. Antes de commitear comprueba que `probar` pasó sobre ese mismo commit y que la rama no avanzó. Argo CD sincroniza el estado. No actualizar un tag mutable para desplegar.

## Instalación de Kubernetes

Antes de correr `ops/instalar.sh`, el estado GitOps que se instalará debe tener el mismo valor `OMEGA_REGISTRY` en el overlay y el digest de la imagen aprobada. El instalador crea `omega-registry` como `imagePullSecret` de solo lectura en `omega-system` y `omega-exec`, fuera de Git. Ingresar `OMEGA_REGISTRY` con el namespace completo y las credenciales de solo lectura cuando el instalador las solicite.

El registro debe usar TLS válido. No se recomienda habilitar registros HTTP sin cifrar en producción. La política de admisión y OMEGA exigen que las imágenes propias provengan del prefijo configurado y estén fijadas por digest. Si los manifiestos base fijan el registro propio del despliegue, la variable `registry` de `infra/k8s/omega-exec/job-admission.yaml` debe tener ese mismo valor: las pruebas la toman de la política y no de `OMEGA_REGISTRY` del CI.

## Imágenes de motores

Los workflows de imágenes propias (`omega-base-legacy`, `omega-bases`, `omega-cdxgen-imagen`, `omega-dast-imagen`, `omega-semgrep-imagen` y `omega-motores-adicionales`) leen el endpoint y las credenciales del archivo local y usan el runner `omega`. Los digests se registran en `omega/engines.py`, `omega/engine_lock.json` o `omega/extended_lock.json`, según el motor; el resumen de cada workflow indica el digest recién publicado para su actualización. Las imágenes de proveedores externos conservan su origen upstream y sus digests verificados. El build del backend que corre en pull requests es temporal y sirve para escaneo; solo el artefacto de producción se publica desde el servidor.
