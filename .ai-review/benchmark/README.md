# Comparación de revisiones

Este directorio reúne los casos, ejemplos sintéticos y cálculo de métricas de la variante v0.2. No modifica las instrucciones ni las herramientas habilitadas en el repositorio. El cálculo usa la biblioteca estándar de Python y registros evaluados por personas. No llama a servicios externos.

## Versiones comparables

Cada fila corresponde a una serie independiente. Usá una copia de trabajo separada para cada versión. Conservá el mismo código funcional dentro de cada serie.

| Serie | Sin piloto | Piloto v0.1 | Piloto v0.2 |
| --- | --- | --- | --- |
| Base de la revisión | `36bb739` | `56c93ff` | `ccbd263` |
| Base anterior al piloto | `d878133` | `47cbb11` | `e969523` |

Los seis identificadores completos están en [el inventario de referencias](../../.github/omega-consolidacion/ramas.tsv). Para la primera serie usá `config.json` y `result-template.json`. Para la segunda, usá esos mismos archivos del commit `e969523`. No mezcles las dos series en un directorio de resultados.

## Procedimiento

1. Elegí el alcance de cada caso de `cases.json`. Si un caso no aplica, excluilo de las tres variantes. Trabajá con ejemplos sintéticos o material autorizado y anonimizado.
2. En sesiones independientes, repetí cada caso tres veces con orden rotativo. Mantené el mismo modelo, permisos, herramientas, presupuesto y alcance. Evitá que el evaluador vea los resultados esperados.
3. Un revisor que desconozca la variante asigna el mismo identificador a observaciones equivalentes y registra su estado en un JSON por ejecución. Guardá los resultados fuera del repositorio. Usá `null` para tiempos y consumos desconocidos. Solo informá exhaustividad si existe una lista de resultados esperados validada de antemano.
4. Desde la raíz ejecutá `python3 .ai-review/benchmark/score.py /ruta/a/resultados`. El directorio debe contener únicamente los JSON de resultados. Revisá por separado las comparaciones incompletas, los ensayos individuales y los de eliminación de una herramienta.
5. Ejecutá las pruebas con `python3 -m unittest discover -s .ai-review/benchmark`.

La comparación mide las respuestas observadas. Por sí sola no demuestra la eficacia de los productos mencionados en los casos.
