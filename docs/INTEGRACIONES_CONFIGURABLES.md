# Activación de las integraciones

## GitLab corporativo

El acceso a GitLab y el ingreso a OMEGA con [Entra ID](IDENTIDAD_Y_APROBACIONES.md#sso-con-microsoft-entra-id) son independientes. La sesión del usuario en el navegador no le da al Core acceso a un proyecto privado.

### Instancia propia de GitLab (Self-Managed)

El Core admite un único servidor GitLab por despliegue. El valor predeterminado es `gitlab.com`. Para usar la instancia corporativa, definí `OMEGA_GITLAB_HOST` en la [configuración de producción](../infra/overlays/corporativo/kustomization.yaml) y desplegá la nueva versión mediante Argo CD.

- Usá solo el dominio DNS, por ejemplo `gitlab.empresa.example`. El servidor debe ofrecer la API v4 en la raíz por HTTPS en el puerto 443. No se admiten prefijos de ruta, puertos personalizados ni redirecciones de descarga a otro dominio.
- Kustomize propaga el dominio a la configuración del Core y a las reglas DNS y HTTPS de Cilium. Verificá resolución, conectividad y confianza en la CA desde el entorno del Core. Si la instancia redirige los ZIP a almacenamiento externo, coordiná con el administrador de GitLab la entrega del archivo desde el propio servidor.
- En OMEGA verificá que **Servidores Git permitidos** muestre el dominio correcto antes de pegar un token. Para una instancia propia usá la URL HTTPS completa. Las rutas abreviadas se rechazan.
- Al cambiar de dominio, pausá las programaciones previas y retirales el token antes del cambio. Importá los proyectos con la URL nueva y volvé a programarlos. Los permisos y tokens del servidor anterior no se trasladan.

### CA propia (certificado privado) y `OMEGA_CA_BUNDLE`

Si el certificado del GitLab, o del servidor Git genérico, lo firma una CA interna, el Core no lo reconoce y la verificación previa falla con el mensaje «El certificado del servidor Git no es de confianza». `OMEGA_CA_BUNDLE` es la ruta, dentro del contenedor del Core, de un archivo PEM con la CA (o la cadena de CA). OMEGA la suma a las CA del sistema y la usa en las dos vías: la API del proveedor y el `git` que clona. Sin la variable no cambia nada. La verificación TLS nunca se desactiva. El Worker no clona repositorios, así que no la necesita. El arranque del Core rechaza una ruta relativa o un archivo inexistente.

**Kubernetes.**

1. Creá el ConfigMap con la CA pública (no es un secreto) en el namespace del Core: `kubectl -n omega-system create configmap omega-git-ca --from-file=ca.crt=./ca-interna.pem`. En desa, el namespace es `omega-system-desa`. El manifiesto ya monta ese ConfigMap, si existe, en `/run/omega-git-ca`.
2. Definí `OMEGA_CA_BUNDLE=/run/omega-git-ca/ca.crt` en el contenedor del Core. En `infra/k8s/omega-system/deployment.yaml` la variable está comentada: descomentala o agregala en tu overlay.
3. Reiniciá el Core (`kubectl -n omega-system rollout restart deployment/omega-core`) y probá el alias con **Probar** en **Ajustes → Bóveda de secretos**.
4. Si preferís un Secret, cambiá el origen del volumen `git-ca` en tu overlay; la ruta del archivo no cambia.

**Docker local.** Montá el PEM de solo lectura en el servicio del Core y definí la variable en `docker/compose.yaml` (hay una línea comentada) o en un archivo override:

```yaml
services:
  core:
    environment:
      OMEGA_CA_BUNDLE: /run/omega-git-ca/ca.crt
    volumes:
      - ./ca-interna.pem:/run/omega-git-ca/ca.crt:ro
```

Con un GitLab propio también se necesita `OMEGA_GITLAB_HOST`: nombre (con o sin punto) o IPv4, con puerto opcional (`gitlab.interno:8443`), sin esquema ni ruta. El puerto solo se acepta en las URL de repositorio cuyo `host:puerto` coincide exactamente con ese valor; en cualquier otro servidor se sigue rechazando. Si el servidor está en una red privada, el host (sin el puerto) queda permitido como destino por esa misma variable. Con el overlay corporativo, la regla de Cilium reemplaza el nombre completo del valor: con puerto hay que ajustar a mano `matchName` y los puertos de salida.

### Mensajes de error

La verificación previa y la descarga informan la causa y nunca incluyen el token ni la salida de `git`:

| Causa | Qué significa |
|---|---|
| Certificado no confiable | La CA no está en el sistema ni en `OMEGA_CA_BUNDLE`. |
| DNS o conexión | El nombre no resuelve, o el servidor rechaza la conexión o no responde. |
| 401 | Credencial inválida o vencida. Solo este caso deja el alias en `EXPIRED`. |
| 403 | Sin permiso de lectura, o límite de uso del servidor. No marca el alias como vencido. |
| 404 | El repositorio o la rama no existe, o el token no tiene acceso. |
| 422 | Rama inválida. |
| 429 | Límite de uso del proveedor. Reintentá más tarde. |

### Proyectos privados

1. Como administrador, verificá que GitLab esté habilitado en **Ajustes → Integraciones → Servidores Git permitidos**.
2. En GitLab, creá un token de acceso de proyecto con vencimiento, rol Reporter y alcance `read_api` si tu organización lo permite. Usá una identidad que pueda leer el código. El Core consulta commits y descarga el ZIP por la API v4 con la cabecera `PRIVATE-TOKEN`.
3. Para una evaluación manual, seleccioná GitLab, ingresá la URL HTTPS completa, por ejemplo `https://gitlab.empresa.example/grupo/subgrupo/proyecto`, la rama y el alias git* de la bóveda (Ajustes → Bóveda de secretos). Verificá que el commit resuelto coincida con el de GitLab.
4. Una programación usa el mismo alias de la bóveda que eligió la fuente original. Verificá la descarga en la siguiente ejecución programada.
5. Para rotarlo, rotá el secreto del alias en **Ajustes → Bóveda de secretos**, probalo (**Probar**, que hace `git ls-remote`) y revocá el anterior en GitLab. Para retirar el acceso, revocalo en GitLab y borrá el alias de la bóveda. Nunca incluyas credenciales en la URL, en Git ni en capturas.

## Bitbucket, Azure DevOps y Git genérico

Spec v1 §2A. Estos servidores no se consultan por API. OMEGA resuelve el commit de la rama con `git ls-remote` y clona por HTTPS. Sin historial hace un clon superficial y no guarda `.git`. Usa el alias git* de la bóveda, que se verifica antes de clonar, igual que en GitHub y GitLab.

1. Habilitalos en **Ajustes → Integraciones → Servidores Git permitidos**. Una instalación que ya tenía proveedores guardados no los activa sola.
2. Cargá el token en **Ajustes → Bóveda de secretos** como `git_token`, con uso «Fuentes git*». La autenticación es Basic, con el usuario que acepta cada servidor:
   - Bitbucket: `x-token-auth`, con un *repository access token*.
   - Azure DevOps: `pat`, con un PAT de lectura de código.
   - Git genérico: `oauth2`.
3. Formatos de URL:
   - Bitbucket: `https://bitbucket.org/espacio/repositorio`.
   - Azure DevOps: `https://dev.azure.com/organizacion/proyecto/_git/repositorio`. También sirve la URL que copia Azure, con `organizacion@` adelante.
4. **Git genérico.** Definí `OMEGA_GIT_HOST` con el host del servidor (nombre o IPv4, con puerto opcional), sin esquema ni ruta. Sumá ese dominio a la salida del Core (`core-inteligencia-egress.yaml` u overlay corporativo). Sin la variable, la opción queda deshabilitada.

`bitbucket.org` y `dev.azure.com` ya están en la salida permitida del Core.

## Especificación OpenAPI y tar.gz

En el paso 1, **Especificación OpenAPI** acepta un único YAML o JSON de hasta 10 MiB. Tiene que declarar `openapi:` o `swagger:`. OMEGA lo analiza como un repositorio que solo contiene ese archivo: corre Spectral, y Schemathesis cuando hay una app para probar. Las corridas registran `source_type` como `openapi-spec`, `tar` o `zip`.

## Motores OMEGA

Desde un host Linux con Docker, acceso de lectura a la imagen histórica y escritura en GHCR, preparar una copia de la base de vulnerabilidades de Grype en SNAPSHOTS/grype y las bases de OSV en SNAPSHOTS/osv. Usar como BASE la referencia completa de la imagen histórica de herramientas por digest. FIXTURE debe apuntar a un repositorio de prueba que incluya los lenguajes, manifiestos y workflows aplicables a los motores seleccionados.

    python3 motores/adicionales/publicar.py --base "$BASE" --snapshots "$SNAPSHOTS" --fixture "$FIXTURE" grype osv checkov bearer presidio scorecard zizmor guarddog

Cada candidato debe ejecutar la receta sin red y producir su artefacto antes de publicarse. Incorporar el cambio de omega/extended_lock.json a Git y desplegar la nueva versión del backend para que el selector habilite esos motores.
