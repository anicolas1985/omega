# Entorno de desarrollo (rama `desa`)

Producción: `https://<nodo>/` (OMEGA) y `/argo` (Argo CD), puerto 443, rama `main`.
Desarrollo: `https://<nodo>:8443/`, rama `desa`, namespaces `omega-system-desa` y `omega-exec-desa`.

Nada de esto se activa solo: Argo CD no vigila `ops/desa`.

## Archivos
- `generar-overlay-desa.py`: genera `infra/overlays/desa/omega-desa.yaml` desde la base de producción
  (renombra namespaces, también dentro de textos, y las políticas de admisión globales con sufijo `-desa`).
  Tras cambiar `infra/k8s/omega-system` o `omega-exec`, regenerar. `--verificar` falla si quedó desfasado.
- `ops/argocd/apps/omega-desa.yaml`: AppProject `omega-desa` (solo puede tocar los namespaces de DESA) y ApplicationSet `omega-desa` (rama `desa`).
- `ops/argocd/apps/traefik-desa.yaml`: abre el puerto 8443 (entrypoint `desa`). Los Ingress de producción están en `websecure` (443).

## Estado
Activo: `omega-root` aplica los dos archivos de `ops/argocd/apps`. Los Secrets de `omega-system-desa` (`omega-registry`,
`omega-tls` copiados de producción; `omega-auth` propio) se crearon a mano: no están en Git. La contraseña de admin de
desarrollo está en `~/.config/omega/dev-admin-password`.

## Flujo: nada llega a main si no viene de desa
1. Se trabaja en `desa` (directo o con ramas que se integran en `desa`). Cada push a `desa` ejecuta `probar`; si el código
   cambió, `publicar` construye la imagen y deja su digest en `desa`. El entorno de desarrollo (:8443) la despliega primero.
2. Cuando desarrollo está bien, se abre un PR `desa` -> `main` (merge commit, no squash: la revisión de la imagen debe
   quedar en la historia de main). Producción la despliega al integrarse.
3. `main` está protegida: exige PR, los checks `probar` y `origen-desa`, y no admite saltarse las reglas ni siquiera a
   administradores. `origen-desa` (`.github/workflows/origen-desa.yml`) falla si el PR no sale de `desa`.
4. En `main` nunca se construye una imagen: si llegara código sin imagen promovida, `publicar` falla y pide pasar por `desa`.
5. Las [bases offline](../../docs/BASES_OFFLINE.md) se actualizan a mano en el servidor, sin commits.

Emergencia: para saltarse las reglas hay que desactivar temporalmente la protección de `main` en GitHub
(Settings > Branches) y volver a activarla después.

## Límites conocidos
- Mismo nodo, mismo kernel y mismo registro que producción: separación lógica, no física.
- El overlay usa la imagen que CI construye en `desa`; producción recibe el mismo digest con pass to main.
- Disco: `/` tiene poco espacio libre; vigilarlo antes de activar.
