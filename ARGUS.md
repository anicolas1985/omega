# ARGUS | Línea de producto dentro de OMEGA

**Rama de trabajo:** `feature/argus`. **Repositorio:** `anicolas1985/omega`.

ARGUS es la plataforma de observación, supervisión y automatización de controles para Blue. OMEGA permanece como herramienta de análisis de software para SAE. Ambos son productos separados a pesar de compartir repositorio e infraestructura en Ganimede.

## Decisiones de diseño

- La rama `feature/argus` es una **línea de desarrollo persistente**, no un cambio destinado a mezclarse automáticamente con `main`.
- **OMEGA sigue en `main`** y conserva sus workflows y despliegue. Nunca desplegar ARGUS sobre la carpeta, la identidad, los volúmenes o la imagen OMEGA.
- ARGUS mantiene sus propios accesos, RBAC de aplicación, credenciales de integraciones, datos, imagen de contenedor y release.
- Utilizar imágenes comunitarias prearmadas para motores. Construir una imagen propia solo para la lógica ARGUS.
- Las operaciones que modifican sistemas requieren identidad técnica separada, autorización, alcance permitido, evidencia y control de ejecución.
- La CA corporativa Microsoft AD CS sigue siendo autoridad emisora. acme2certifier es **candidato** para API ACME, no infraestructura ya activada.
- Akamai será integración EdgeGrid, inicialmente de lectura.
- El catálogo comunitario y prototipo previo alojados en `security-platform` son **fuentes para migración selectiva**, no se importarán completos sin revisar qué dependencias y componentes siguen siendo necesarios.
- La decisión de mantener una rama permanente implica divergencia respecto de `main`: las correcciones relevantes de seguridad deben evaluarse y trasladarse expresamente. No mezclar releases ni usar un workflow compartido con despliegue automático de ambos productos.

## Próximo paso de implementación
1. Incorporar el Core de ARGUS y su pipeline de CI propios dentro de la rama.
2. Definir el RBAC aplicativo y su autenticación antes de exponer la interfaz a Blue.
3. Incorporar catálogo de imágenes por digest, Jobs de ejecución acotada y persistencia de evidencia.
4. Agregar conectores de Control Health, AD CS/ACME y Akamai por etapas.
5. Validar runtime y recursos en Ganimede antes de activar despliegue.

**Estado:** rama creada; este documento no despliega servicios ni modifica la instancia existente de OMEGA.
