# Evidencia de autenticación y datos en OpenAPI

La próxima implementación del contrato de una evaluación debe distinguir las declaraciones del repositorio, las inferencias del código y las comprobaciones dinámicas. La ausencia de una declaración no acredita que una ruta sea pública ni que carezca de controles.

Para cada ruta y método se debe conservar la procedencia y exponer lo siguiente:

- El esquema de autenticación declarado, incluidos requisitos globales y excepciones por operación, sin guardar valores de credenciales.
- Los parámetros, encabezados, cuerpos, respuestas y tipos declarados, y los campos identificados en el código con su ubicación.
- La protección inferida desde el código, con ubicación y limitaciones. El middleware, un proxy o configuración externa pueden no ser visibles.
- El resultado dinámico y sus condiciones de ejecución cuando exista evidencia, distinguiendo confirmado, descartado, no probado e inconcluso.
- Las diferencias entre declaración, código y comportamiento, sin presentar la ausencia de evidencia como una vulnerabilidad confirmada.

El contrato generado debe estar disponible por evaluación para descargar y visualizar en Swagger. Se debe indicar si procede de una especificación existente o fue inferido. Cuando no se pueda generar, la evaluación debe mostrarlo expresamente y conservar el diagnóstico. Los repositorios sin endpoints detectables requieren un estado explícito, sin inventar rutas ni autenticación.
