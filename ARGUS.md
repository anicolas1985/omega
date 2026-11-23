# ARGUS | Línea de producto dentro de OMEGA

**Repositorio:** `anicolas1985/omega`. **Rama GitOps:** `main`; desarrollo mediante PRs independientes.

ARGUS es la plataforma de observación, supervisión y automatización de controles para Blue. OMEGA permanece como herramienta de análisis de software para SAE. Ambos son productos separados a pesar de compartir repositorio e infraestructura en Ganimede.

## Decisiones de diseño

- La aplicación ARGUS vive en `argus/` y se versiona mediante CI/CD independiente. La configuración GitOps apunta a `main`; no se despliega código no aprobado.
- **OMEGA y ARGUS comparten `main`, pero OMEGA conserva sus workflows y despliegue. Nunca desplegar ARGUS sobre la carpeta, la identidad, los volúmenes o la imagen OMEGA.
- ARGUS mantiene sus propios accesos, RBAC de aplicación, credenciales de integraciones, datos, imagen de contenedor y release.
- Utilizar imágenes comunitarias prearmadas para motores. Construir una imagen propia solo para la lógica ARGUS.
- Las operaciones que modifican sistemas requieren identidad técnica separada, autorización, alcance permitido, evidencia y control de ejecución.
- La CA corporativa Microsoft AD CS sigue siendo autoridad emisora. acme2certifier es **candidato** para API ACME, no infraestructura ya activada.
- Akamai será integración EdgeGrid, inicialmente de lectura.
- El catálogo comunitario y prototipo previo alojados en `security-platform` son **fuentes para migración selectiva**, no se importarán completos sin revisar qué dependencias y componentes siguen siendo necesarios.
- Los releases y los workflows son independientes y se activan por rutas; el despliegue de ARGUS se limita a `argus-system`.

## Próximo paso de implementación
1. Incorporar el Core de ARGUS y su pipeline de CI propios dentro de la rama.
2. Definir el RBAC aplicativo y su autenticación antes de exponer la interfaz a Blue.
3. Incorporar catálogo de imágenes por digest, Jobs de ejecución acotada y persistencia de evidencia.
4. Agregar conectores de Control Health, AD CS/ACME y Akamai por etapas.
5. Validar runtime y recursos en Ganimede antes de activar despliegue.

**Estado:** los manifiestos y el pipeline de despliegue están versionados. El estado efectivo del despliegue se acredita únicamente con CI y un smoke exitoso en Ganimede.
