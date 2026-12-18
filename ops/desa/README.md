# Entorno de desarrollo (rama `desa`)

Producción: `https://<nodo>/` (OMEGA) y `/argo` (Argo CD), puerto 443, rama `main`.
Desarrollo: `https://<nodo>:8443/`, rama `desa`, namespaces `omega-dev-system` y `omega-dev-exec`.

Nada de esto se activa solo: Argo CD no vigila `ops/desa`.

## Archivos
- `generar-overlay-desa.py`: genera `infra/overlays/desa/omega-dev.yaml` desde la base de producción
  (renombra namespaces, también dentro de textos, y las políticas de admisión globales con sufijo `-dev`).
  Tras cambiar `infra/k8s/omega-system` o `omega-exec`, regenerar. `--verificar` falla si quedó desfasado.
- `argocd-desa.yaml`: AppProject `omega-desa` (solo puede tocar `omega-dev-*`) y ApplicationSet `omega-v2-desa` (rama `desa`).
- `traefik-puerto-8443.yaml`: abre el puerto 8443 (entrypoint `desa`).

## Activar (en este orden)
1. Liberar `127.0.0.1:8443` (hoy lo ocupa un `kubectl port-forward` de DefectDojo).
2. Producción solo en el 443: agregar `traefik.ingress.kubernetes.io/router.entrypoints: websecure` a los Ingress
   `omega` (`infra/k8s/omega-system/ingress.yaml`) y `argocd` (`ops/argocd/apps/argocd-ingress.yaml`). Sin esto,
   producción también respondería en el 8443.
3. `kubectl apply -f ops/desa/traefik-puerto-8443.yaml` (Traefik se reinicia: corte de segundos en `/` y `/argo`).
4. Crear en `omega-dev-system` los Secrets que usa OMEGA: `omega-registry`, `omega-auth`, `omega-tls`,
   `omega-dojo-ca`, `omega-oidc`, `omega-defectdojo`, `omega-schedule-git`. Credenciales propias de desarrollo.
5. Activar: copiar `ops/desa/argocd-desa.yaml` a `ops/argocd/apps/` en `main`.

## Límites conocidos
- Mismo nodo, mismo kernel y mismo registro que producción: separación lógica, no física.
- Hasta que CI construya imágenes en `desa`, el overlay usa el mismo digest que producción.
- Disco: `/` tiene poco espacio libre; vigilarlo antes de activar.
