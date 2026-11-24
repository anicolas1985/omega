# ARGUS | Línea de producto dentro de OMEGA

**Repositorio:** `anicolas1985/omega`. **Rama GitOps:** `main`; desarrollo mediante PRs independientes.

ARGUS es la plataforma de observación, supervisión y automatización de controles para Blue. OMEGA permanece como herramienta de análisis de software para SAE. Ambos son productos separados a pesar de compartir repositorio e infraestructura en Ganimede.

## Decisiones de diseño

- La aplicación ARGUS vive en `argus/` y se versiona mediante CI/CD independiente. La configuración GitOps apunta a `main`; no se despliega código no aprobado.
- OMEGA y ARGUS comparten `main`, pero OMEGA conserva sus workflows y despliegue. Nunca desplegar ARGUS sobre la carpeta, la identidad, los volúmenes o la imagen OMEGA.
- ARGUS mantiene sus propios accesos, RBAC de aplicación, credenciales de integraciones, datos, imagen de contenedor y release.
- Utilizar imágenes comunitarias prearmadas para motores. Construir una imagen propia solo para la lógica ARGUS.
- Las operaciones que modifican sistemas requieren identidad técnica separada, autorización, alcance permitido, evidencia y control de ejecución.
- La CA corporativa Microsoft AD CS sigue siendo autoridad emisora. acme2certifier es **candidato** para API ACME, no infraestructura ya activada.
- Akamai será integración EdgeGrid, inicialmente de lectura.
- El catálogo comunitario y prototipo previo alojados en `security-platform` son **fuentes para migración selectiva**, no se importarán completos sin revisar qué dependencias y componentes siguen siendo necesarios.
- Los releases y los workflows son independientes y se activan por rutas; el despliegue de ARGUS se limita a `argus-system`.

## Operación en Ganimede

Control Health y Kubescape se ejecutan en Kubernetes. Los colectores de Podman, OpenSCAP y TLS se configuran por activo. El conector EdgeGrid consulta la versión de producción de una configuración Akamai AppSec autorizada. El tablero de inventario concilia las observaciones recibidas con los activos esperados.

El ciclo de certificados corre en el host autorizado, con ACME para la emisión y la renovación y un conector Windows para la revocación directa en AD CS. La activación depende de la CA y la plantilla del entorno. La [guía de integraciones](docs/INTEGRACIONES_CONFIGURABLES.md) incluye el alta de colectores, el acceso con Entra ID y la trazabilidad de una evaluación OMEGA.
