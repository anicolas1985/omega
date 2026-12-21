# Evidencia de autenticación y datos en OpenAPI

La próxima implementación del contrato de una evaluación debe distinguir las declaraciones del repositorio, las inferencias del código y las comprobaciones dinámicas. La ausencia de una declaración no acredita que una ruta sea pública ni que carezca de controles.

Para cada ruta y método se debe conservar la procedencia y exponer lo siguiente:

- El esquema de autenticación declarado, incluidos requisitos globales y excepciones por operación, sin guardar valores de credenciales.
- Los parámetros, encabezados, cuerpos, respuestas y tipos declarados, y los campos identificados en el código con su ubicación.
- La protección inferida desde el código, con ubicación y limitaciones. El middleware, un proxy o configuración externa pueden no ser visibles.
- El resultado dinámico y sus condiciones de ejecución cuando exista evidencia, distinguiendo confirmado, descartado, no probado e inconcluso.
- Las diferencias entre declaración, código y comportamiento, sin presentar la ausencia de evidencia como una vulnerabilidad confirmada.

El contrato generado debe estar disponible por evaluación para descargar y visualizar en Swagger. Se debe indicar si procede de una especificación existente o fue inferido. Cuando no se pueda generar, la evaluación debe mostrarlo expresamente y conservar el diagnóstico. Los repositorios sin endpoints detectables requieren un estado explícito, sin inventar rutas ni autenticación.

## Estado de la conservación del contrato

Las nuevas evaluaciones conservan el documento OpenAPI y su inventario al crearse, en la misma transacción. La descarga usa esa copia aunque venza el ZIP. El visor Swagger permite seleccionar la evaluación y mantiene la ejecución de operaciones deshabilitada.

Se conservan los requisitos globales y las excepciones de autenticación de cada operación, parámetros, cuerpos, respuestas y componentes declarados en OpenAPI JSON o YAML. La autenticación inferida se marca como no determinada. Esto no acredita que el servidor aplique el contrato. El contraste con middleware y evidencia dinámica sigue pendiente.

Las evaluaciones anteriores sin contrato guardado conservan la generación a demanda cuando sus fuentes o informes archivados están disponibles. No se puede reconstruir evidencia que ya fue eliminada. Las referencias externas no se descargan desde Swagger. El lector YAML rechaza aliases para evitar su expansión.


## Inventario visible por operación

Swagger por evaluación muestra los modelos reutilizables y la extensión `x-omega-datos`. Esta sección enumera
nombres de campos y tipos declarados o inferidos, clasifica por nombre y señala campos inferidos que no figuran
en la especificación. No incluye valores ni ejemplos en el inventario, no ejecuta llamadas a la API evaluada y
no cambia sus declaraciones. Un campo sin clasificar requiere revisión; una operación sin evidencia no prueba
que no trate datos. Para evaluaciones anteriores se utiliza el contrato y el inventario que ya estaban guardados.
