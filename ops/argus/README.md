# ARGUS | Argo CD de Ganimede

ARGUS usa **la misma instancia Argo CD y el clúster k3d-security-lab de OMEGA**, pero es otra Application, otro AppProject y otro namespace. No se modifica ningún recurso de OMEGA.

**Importante: NO sincronizar este manifiesto hasta preparar las credenciales y publicar la imagen.** `infra/k8s/argus-system/deployment.yaml` contiene intencionalmente un digest todo ceros para que el despliegue falle cerrado antes de publicar una versión verificada. No hay ejecución automática desde GitHub.

## Preflight no destructivo (Ganimede)
```bash
test "$(hostname -s)" = ganimede
kubectl --context k3d-security-lab get nodes
kubectl --context k3d-security-lab -n argocd get deploy argocd-repo-server
kubectl --context k3d-security-lab get storageclass local-path
kubectl --context k3d-security-lab kustomize infra/k8s/argus-system > /dev/null
kubectl --context k3d-security-lab -n omega-system get deploy
```

## Preparación antes del despliegue
1. Publicar `argus/Dockerfile` en GHCR y obtener digest inmutable verificado.
2. Sustituir la referencia todo ceros de `deployment.yaml` por ese digest y revisar el cambio en Git.
3. Preparar un Secret `argus-ghcr` de lectura de GHCR en `argus-system`, **sin reutilizar el de OMEGA**. Permisos de pull sobre paquete ARGUS solamente.
4. Generar dos tokens **distintos**, aleatorios y de mínimo 20 caracteres, con permisos de archivos restringidos. Crear Secret `argus-auth` con claves `admin-token` y `viewer-token` exclusivamente en `argus-system`.
5. Asegurar que `argus-system` tenga PodSecurity restricted y que Cilium aplique default deny; no desplegar en ausencia de aislamiento comprobable.

Ejemplo de Secret desde archivos locales fuera de Git (el administrador prepara previamente `admin-token` y `viewer-token`):
```bash
kubectl --context k3d-security-lab -n argus-system create secret generic argus-auth \
  --from-file=admin-token=/ruta-segura/admin-token \
  --from-file=viewer-token=/ruta-segura/viewer-token
```
No copiar tokens al repositorio ni a logs. La autenticación con tokens estáticos solo es adecuada para laboratorio; no equivale a SSO/OIDC y RBAC productivo.

## Registro y sincronización, solo después del preflight
```bash
kubectl --context k3d-security-lab apply -f ops/argus/argocd-app.yaml
kubectl --context k3d-security-lab -n argocd get application argus
# La sincronización se inicia explícitamente con el mecanismo administrativo del clúster.
kubectl --context k3d-security-lab -n argocd get application argus -o jsonpath='{.status.sync.status}'
kubectl --context k3d-security-lab -n argus-system rollout status deployment/argus-core --timeout=180s
kubectl --context k3d-security-lab -n argus-system port-forward --address 127.0.0.1 svc/argus-core 18082:18082
```
Desde otra sesión de Ganimede:
```bash
curl --noproxy '*' --fail http://127.0.0.1:18082/healthz
```

## Límites
- El MVP solo registra observaciones **declaradas manualmente**; no confundirlas con verificaciones efectivas.
- No ejecutar OpenSCAP, Kubescape, Docker Bench ni emisión de certificados desde esta versión.
- No exponer API fuera de loopback; no está lista para Blue productivo.
- No contiene ingress público, credenciales de Kubernetes para el Core ni acceso al socket Docker.
- No modificar el despliegue OMEGA durante pruebas de ARGUS.
- Antes de operaciones productivas: SSO/OIDC, roles y alcances, secret manager, auditoría, backup/restore probados, imagen por digest, aislamiento de egress y pruebas E2E.
