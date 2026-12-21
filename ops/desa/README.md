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

## TLS renovable en DESA con cert-manager (optativo)

Sin `infra/overlays/desa/tls-acme.json`, el despliegue sigue usando `omega-tls`; no se genera un
`Certificate`, no se cambia el Ingress y no hace falta instalar cert-manager. Se mantiene la PKI existente.
El modo ACME afecta solo el acceso directo de DESA en `:8443`: no modifica el host compartido
`/desa/omega`, producción, Argo CD ni las reglas de exposición de red.

**Requisitos:** cert-manager con sus CRD instalados, un `ClusterIssuer` listo para Let’s Encrypt
mediante [DNS-01](https://cert-manager.io/docs/configuration/acme/dns01/) y un FQDN bajo un dominio que
controles. Usá un FQDN dedicado para DESA, distinto del de producción. No hace falta conocer el
nombre interno del nodo ni hacerlo público: los clientes deben resolver el FQDN al Ingress (por DNS interno
si corresponde), y el emisor debe poder publicar el TXT de validación en el DNS público. Este modo no admite
IP ni nombres internos en el certificado; para esos casos se conserva la PKI correspondiente. Las credenciales
DNS se aprovisionan del lado de cert-manager, nunca en Git ni en OMEGA.

1. **Emitir sin cambiar el acceso.** Creá `infra/overlays/desa/tls-acme.json` con las claves
   `host` (FQDN real, sin esquema ni puerto), `cluster_issuer` (nombre real del emisor instalado) y
   `activar_en_ingress` (booleano `false`). Ejecutá `python3 ops/desa/generar-overlay-desa.py` y
   versioná el JSON y el `omega-desa.yaml` regenerado en `desa`. Argo CD aplicará el
   `Certificate` del overlay existente; cert-manager emitirá y renovará el Secret separado
   `omega-tls-acme` en `omega-system-desa`. Verificá antes de seguir:
   ```sh
   kubectl get clusterissuer
   kubectl -n omega-system-desa wait --for=condition=Ready certificate/omega-tls-acme --timeout=10m
   ```
2. **Activar el certificado.** Una vez `Ready=True`, cambiá `activar_en_ingress` a `true`, regenerá
   y versioná ambos archivos. El Ingress directo seleccionará ese FQDN y el Secret administrado.
   Verificá el acceso con `https://<host>:8443/desa/omega` sin desactivar la validación TLS. Si está habilitado
   OIDC, registrá el callback para este host y puerto antes del cambio. No abrir 80 ni 443 para DNS-01.
3. **Volver atrás.** Poné el booleano en `false`, regenerá y sincronizá; el acceso directo vuelve
   al Secret `omega-tls` existente. Si querés dejar de renovar también, quitá el JSON y regenerá.
   Como Argo CD no usa `prune`, la eliminación del recurso `Certificate` es una operación separada
   que debe aprobarse y ejecutarse en el clúster.
