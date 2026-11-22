# Restauración de OMEGA v2 en Ganimede con GitHub Actions

Workflow: `.github/workflows/restaurar-omega-v2.yml`.

## Qué recupera

- Crea (si faltan) un AppProject `omega-v2` y las Applications `omega-ux-preview` y `omega-v2-runner` en Argo CD.
- Sincroniza ambas desde `main` con `prune: false`.
- Despliega la interfaz v2 de **solo lectura**, interna, sin Ingress ni NodePort.
- Reconcilia el ServiceAccount/RBAC y la ConfigMap de tres motores candidatos, sin ejecutar Jobs automáticamente.
- Valida `Synced/Healthy`, rollout y respuestas HTTP `/salud`, `/v2` y `/v2/evaluaciones`.
- Conserva `omega-datos` y evita recrear el Deployment legacy `omega`.

## Cómo ejecutar

La incorporación de este workflow a `main` lo ejecuta una vez. Para repetirlo, usar **GitHub → Actions → Restaurar OMEGA v2 en Argo CD (Ganimede) → Run workflow (branch main)**. Requiere el runner `ganimede` en línea con etiquetas `self-hosted, linux, omega`, `kubectl`, el contexto `k3d-security-lab`, el Secret `omega-ghcr` y el PVC `omega-datos` Bound.

El workflow falla y deja diagnóstico si algún requisito o despliegue falla. No borra volúmenes, no recrea k3d y no reinstala Argo CD.

Una vez ejecutado el workflow de restauración, el runner instala `omega-v2-port-forward.service` como unidad `systemd --user` (loopback, sin exponer la red), habilita el reinicio automático y valida HTTP 200. El acceso local queda en **http://127.0.0.1:18081/v2**, sin mantener ninguna terminal abierta. Requiere systemd del usuario activo y `loginctl enable-linger`; si faltan permisos, el workflow informa el motivo y no expone servicios.

Acceso manual de emergencia (solo si la unidad no puede arrancarse):

```bash
kubectl --context k3d-security-lab -n omega-poc port-forward svc/omega-ux-preview 18081:8080
```

Abrir **http://localhost:18081/v2**.

## Límites que no debemos ocultar

Esto recupera **todos los componentes v2 actualmente listos para despliegue declarativo**; no es todavía una aplicación v2 funcionalmente completa. La interfaz es una preview de lectura basada en fotografías anteriores. El runner está implementado como infraestructura y los motores pueden probarse por Jobs, pero la UI todavía no solicita escaneos al Core v2. Faltan integración, motores adicionales, catálogo SAE, SSO/RBAC de personas, informes/aprobaciones y pruebas funcionales end-to-end.

No exponer la preview en redes públicas o compartidas antes de incorporar autenticación y autorización. La falta de archivos, permisos o credenciales de Kubernetes no debe resolverse imprimiendo secretos en Actions.
