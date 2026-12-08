---
name: ai-core-evaluation
description: "Comparar uso de skills frente a línea base."
---
# ai-core-evaluation
Procedimiento propio de AI-Core, no copia oficial de AI-Core.

## Método
Usar misma tarea, commit, modelo, esfuerzo, entorno y presupuesto; separar sesiones. Registrar tokens si el runtime los informa, duración, hallazgos confirmados y falsos positivos, pruebas, cambios innecesarios y regresiones. Comparar varias tareas representativas; no inferir métricas ausentes.

## Entrega
Fila de evaluación reproducible y recomendación de conservar, ajustar o retirar.
Aplicar las reglas del AGENTS.md y respetar el modo lectura o escritura autorizado. No repetir trabajo con evidencia vigente. No cargar otras skills sin una necesidad concreta.
