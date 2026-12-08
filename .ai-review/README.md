# Paquete piloto de revisión

Incluye las cinco fases, con 13 procedimientos originales basados en las capacidades identificadas en repositorios públicos. No contiene ni instala los SKILL.md originales de terceros, plugins, hooks, scripts de auditoría externos ni binarios. El registro enumera los candidatos originales para revisión posterior. No afirmar equivalencia con las skills originales ni resultados demostrados.

## Integración reversible
1. Elegir una rama de evaluación temporal a partir del SHA objetivo; mantener el árbol limpio y guardar las modificaciones preexistentes.
2. Copiar `.agents/skills/pilot-*` y `.ai-review/` desde este paquete, preservando cualquier archivo existente. Integrar el bloque de AGENTS.md con las instrucciones actuales; no reemplazar el archivo completo si existe.
3. En Codex comprobar descubrimiento de las skills. En Claude Code o Gemini CLI, usar descubrimiento nativo cuando esté disponible o pedir explícitamente leer AGENTS.md y la ruta exacta. No instalar copias adicionales si ya se descubren. Las interfaces web y Code Review de GitHub pueden no tener el mismo mecanismo; verificar por entorno.
4. Primera petición: «Revisá esta rama en solo lectura con pilot-unslop-code y, si corresponde, pilot-code-review. Enumerá candidatos a eliminar con evidencia de uso y pruebas requeridas. No edites nada».
5. Aprobadas las correcciones, aplicarlas en cambios separados de la configuración piloto. Conservar SHA inicial y evidencia antes/después.
6. Registrar experimentos en evaluations.csv. Para retirar el piloto, revertir solo el commit de configuración o eliminar exactamente los archivos del piloto; preservar los cambios de código aceptados. No reescribir historial.

## Incorporación posterior de originales
Usar registry.json para localizar los repositorios. Validar licencia, revisión fija, carpeta exacta y dependencias, inspeccionar contenido completo y escanear con herramienta aprobada antes de activar. Registrar hash y aceptación. Sustituir una capacidad por su alternativa original, no activar ambas para la misma tarea. Los nombres candidatos pueden cambiar entre revisiones; no se fijó ningún commit de terceros. SkillSpector no está incluido ni ejecutado.

## Evaluación
Comparar baseline sin piloto y variante con piloto usando misma revisión y tareas equivalentes en sesiones aisladas. Medir tokens reportados por el runtime, tiempo, calidad y regresiones. No usar el número de líneas como única métrica. Dejar vacíos datos no disponibles. No inferir resultados de los repositorios públicos.
