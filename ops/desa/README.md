# Entorno de desarrollo (rama `desa`)

Producción: `https://<nodo>/` (OMEGA) y `/argo` (Argo CD), puerto 443, rama `main`.
Desarrollo: `https://<nodo>:8443/`, rama `desa`, namespaces `omega-dev-system` y `omega-dev-exec`.

Nada de esto se activa solo: Argo CD no vigila `ops/desa`.

## Archivos
- `generar-overlay-desa.py`: genera `infra/overlays/desa/omega-dev.yaml` desde la base de producción
  (renombra namespaces, también dentro de textos, y las políticas de admisión globales con sufijo `-dev`).
  Tras cambiar `infra/k8s/omega-system` o `omega-exec`, regenerar. `--verificar` falla si quedó desfasado.
- `ops/argocd/apps/omega-desa.yaml`: AppProject `omega-desa` (solo puede tocar `omega-dev-*`) y ApplicationSet `omega-v2-desa` (rama `desa`).
- `ops/argocd/apps/traefik-desa.yaml`: abre el puerto 8443 (entrypoint `desa`). Los Ingress de producción están en `websecure` (443).

## Estado
Activo: `omega-root` aplica los dos archivos de `ops/argocd/apps`. Los Secrets de `omega-dev-system` (`omega-registry`,
`omega-tls` copiados de producción; `omega-auth` propio) se crearon a mano: no están en Git. La contraseña de admin de
desarrollo está en `~/.config/omega/dev-admin-password`.

## Límites conocidos
- Mismo nodo, mismo kernel y mismo registro que producción: separación lógica, no física.
- Hasta que CI construya imágenes en `desa`, el overlay usa el mismo digest que producción.
- Disco: `/` tiene poco espacio libre; vigilarlo antes de activar.
