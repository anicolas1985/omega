# Despliegue ARGUS | Ganimede

ARGUS es una **Application de Argo CD separada** de OMEGA dentro del clúster `k3d-security-lab`. OMEGA mantiene sus namespaces, PVC, ServiceAccounts y CI/CD. **No utilizar `security-platform`.**

## Ciclo de entrega

La workflow [`.github/workflows/argus-deploy.yml`](../../.github/workflows/argus-deploy.yml), cuando se fusionan cambios ARGUS a `main`:

1. Ejecuta pruebas unitarias, valida manifiestos y construye una imagen local para smoke HTTP.
2. Publica la imagen propia `ghcr.io/anicolas1985/argus` en GHCR con tag derivado del commit y obtiene su digest.
3. Actualiza **solo** `infra/k8s/argus-system/deployment.yaml` con una etiqueta local `digest-<sha256>` derivada del digest verificado; realiza un commit GitOps sin reactivar workflows.
4. En el runner Linux de Ganimede comprueba el clúster, Argo CD y OMEGA; no modifica OMEGA.
5. Autentica temporalmente contra GHCR, descarga la imagen **por digest**, crea la etiqueta local `ghcr.io/anicolas1985/argus:digest-<sha256>` y la importa en los nodos de K3d. Kubernetes utiliza exactamente esa etiqueta con `imagePullPolicy: Never`; **no guarda tokens GHCR caducos como imagePullSecret**. La igualdad de contenido se verifica antes de importar. Se deberá reimportar la imagen si se reconstruyen nodos.
6. Crea `argus-system`, con política PodSecurity restricted y Secret independiente de laboratorio `argus-auth`. Los dos tokens se generan aleatoriamente y quedan guardados con permisos de usuario en `~/.local/share/argus-auth` de Ganimede. Nunca se imprimen en el log ni se suben a GitHub.
7. Registra AppProject `argus-blue` y Application `argus`, fija su `targetRevision` al **commit exacto** del manifiesto publicado, sincroniza sin prune y exige estado `Synced/Healthy`, revisión esperada y un Core `Ready`.
8. Ejecuta pruebas HTTP: salud, consola HTML/CSS/JS, resumen de estado, catálogo de cinco casos, autenticación separada y rechazo a lectura de auditoría desde Viewer.
9. Si existe systemd de usuario, habilita `argus-core-port-forward.service` en `127.0.0.1:18082` de Ganimede.

## Verificación manual desde Ganimede

```bash
kubectl --context k3d-security-lab -n argocd get application argus
kubectl --context k3d-security-lab -n argus-system get deploy,svc,pvc,networkpolicy
curl --noproxy '*' http://127.0.0.1:18082/healthz\n# Panel web desde el navegador de Ganimede: http://127.0.0.1:18082/
```

La API requiere Bearer Token independiente de OMEGA; quien tenga acceso autorizado a Ganimede puede consultar su token local de laboratorio bajo `~/.local/share/argus-auth/`. No copiarlo a repositorios ni registros.

## Controles y límites

- El namespace `argus-system` está aislado con `NetworkPolicy` de denegación por defecto, PodSecurity restricted, cuota y PVC propio.
- El Core no tiene token de ServiceAccount, socket Docker, acceso a credenciales de OMEGA ni conectores de escaneo.
- El esquema de autorización inicial es **de laboratorio** (admin/viewer por token), no SSO/RBAC corporativo.
- Los otros cuatro casos de uso del catálogo son planes, no motores activos. No se afirma ejecución de OpenSCAP, Kubescape, Docker Bench ni emisión por AD CS.
- El puerto local permite inspección mediante port-forward desde el host; **no publicar fuera de loopback** mientras no exista SSO/OIDC, HTTPS y controles de acceso apropiados.
- No existe alta disponibilidad; SQLite permanece en PVC local. La recuperación desde backup debe verificarse antes de productivizar.
- La imagen se precarga al clúster mediante K3d y requiere recreación/importación explícita tras reconstruir nodos. Una futura solución de imágenes privadas de lectura prolongada requiere credencial específica o repositorio privado interno.
- Si faltan permisos sobre el clúster, token GHCR de lectura, Cilium o el runner Linux adecuado, el job falla. Un workflow aprobado no acredita despliegue real si el job finalizó con error.
