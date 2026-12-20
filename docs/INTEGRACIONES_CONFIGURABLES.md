# Activación de las integraciones

## GitLab corporativo

El acceso a GitLab y el ingreso a OMEGA con [Entra ID](IDENTIDAD_Y_APROBACIONES.md#sso-con-microsoft-entra-id) son independientes. La sesión del usuario en el navegador no le da al Core acceso a un proyecto privado.

### Instancia propia de GitLab (Self-Managed)

El Core admite un único servidor GitLab por despliegue. El valor predeterminado es `gitlab.com`. Para usar la instancia corporativa, definí `OMEGA_GITLAB_HOST` en la [configuración de producción](../infra/overlays/corporativo/kustomization.yaml) y desplegá la nueva versión mediante Argo CD.

- Usá solo el dominio DNS, por ejemplo `gitlab.empresa.example`. El servidor debe ofrecer la API v4 en la raíz por HTTPS en el puerto 443. No se admiten prefijos de ruta, puertos personalizados ni redirecciones de descarga a otro dominio.
- Kustomize propaga el dominio a la configuración del Core y a las reglas DNS y HTTPS de Cilium. Verificá resolución, conectividad y confianza en la CA desde el entorno del Core. Si la instancia redirige los ZIP a almacenamiento externo, coordiná con el administrador de GitLab la entrega del archivo desde el propio servidor.
- En OMEGA verificá que **Servidores Git permitidos** muestre el dominio correcto antes de pegar un token. Para una instancia propia usá la URL HTTPS completa. Las rutas abreviadas se rechazan.
- Al cambiar de dominio, pausá las programaciones previas y retirales el token antes del cambio. Importá los proyectos con la URL nueva y volvé a programarlos. Los permisos y tokens del servidor anterior no se trasladan.

### Proyectos privados

1. Como administrador, verificá que GitLab esté habilitado en **Ajustes → Integraciones → Servidores Git permitidos**.
2. En GitLab, creá un token de acceso de proyecto con vencimiento, rol Reporter y alcance `read_api` si tu organización lo permite. Usá una identidad que pueda leer el código. El Core consulta commits y descarga el ZIP por la API v4 con la cabecera `PRIVATE-TOKEN`.
3. Para una evaluación manual, seleccioná GitLab, ingresá la URL HTTPS completa, por ejemplo `https://gitlab.empresa.example/grupo/subgrupo/proyecto`, la rama y el alias git* de la bóveda (Ajustes → Bóveda de secretos). Verificá que el commit resuelto coincida con el de GitLab.
4. Para una programación, como administrador abrí **Ajustes → Integraciones → Tokens de integraciones → Git de las programaciones**. Ingresá la misma URL y el token, y elegí **Guardar token**. OMEGA guarda la credencial por repositorio en el Secret `omega-schedule-git` de `omega-system`. Esperá a que Kubernetes propague el cambio. El indicador **Configurado** confirma la presencia del token. Verificá la descarga en la siguiente ejecución programada.
5. Para rotarlo, guardá el reemplazo, comprobá la descarga y revocá el anterior en GitLab. Para retirar el acceso, revocalo en GitLab y usá **Quitar token** en OMEGA. Nunca incluyas credenciales en la URL, en Git ni en capturas.

## Motores OMEGA

Desde un host Linux con Docker, acceso de lectura a la imagen histórica y escritura en GHCR, preparar una copia de la base de vulnerabilidades de Grype en SNAPSHOTS/grype y las bases de OSV en SNAPSHOTS/osv. Usar como BASE la referencia completa de la imagen histórica de herramientas por digest. FIXTURE debe apuntar a un repositorio de prueba que incluya los lenguajes, manifiestos y workflows aplicables a los motores seleccionados.

    python3 motores/adicionales/publicar.py --base "$BASE" --snapshots "$SNAPSHOTS" --fixture "$FIXTURE" grype osv checkov bearer presidio scorecard zizmor guarddog

Cada candidato debe ejecutar la receta sin red y producir su artefacto antes de publicarse. Incorporar el cambio de omega/extended_lock.json a Git y desplegar la nueva versión del backend para que el selector habilite esos motores.
