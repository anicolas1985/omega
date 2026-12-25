# Biblioteca de reglas SAST

Ajustes → Biblioteca de controles → «Reglas de los motores SAST» lista las reglas de Semgrep y Opengrep y permite elegir qué pasa con cada una.

## Catálogo

`omega/catalogo_reglas.json` se genera desde los YAML (`motores/opengrep/reglas-*/*.yml`, `reglas-flujos.yml`, `motores/semgrep/reglas.yml` y `reglas-ruidosas.yml`). Cada regla trae id, mensaje corto, motor, fuente, lenguaje, OWASP (Top 10 y LLM), CWE, severidad original, confianza, taint, estado por defecto y severidad OMEGA. Los datos que faltan quedan en `null` y la interfaz los muestra como `-`.

Regenerar tras cambiar un YAML:

```
python3 -m omega.catalogo_reglas
python3 -m omega.catalogo_reglas --verificar
```

`tests/test_catalogo_reglas.py` falla si el JSON no coincide con los YAML.

## Estados

- **informativa**: el hallazgo se informa sin cambios.
- **bloqueante**: el hallazgo toma la severidad elegida (crítica, alta, media o baja; si falta, la de OMEGA), queda marcado y hace fallar el gate OPA aunque `fail_on` no lo alcance. Respeta las excepciones y «solo nuevos».
- **deshabilitada**: el hallazgo se descarta al normalizar el SARIF. No cuenta en hallazgos ni gate. El resultado del análisis lleva `reglas_deshabilitadas` con cuántos se descartaron por regla.

Las reglas heredadas (sin estado por defecto) admiten bloqueante o deshabilitada; sin cambio se comportan como siempre.

## Precedencia

Cambio de regla, luego cambio de categoría OWASP, luego estado por defecto del catálogo. Si varias categorías de una regla chocan: bloqueante, informativa, deshabilitada (nunca se deshabilita en silencio).

## Foto por evaluación

Al crear la evaluación se guarda en `evaluacion_reglas_estado` la foto de los cambios vigentes. El análisis usa esa foto, así que cambiar un estado después no altera una evaluación ya creada. Las evaluaciones anteriores a la tabla usan los estados por defecto del catálogo.

Un reintento (de una herramienta pendiente o repetición de la evaluación) crea una evaluación nueva y toma una foto nueva: usa los estados vigentes en ese momento, no los de la evaluación de origen. Si los estados cambiaron entre una y otra, los resultados de ambas pueden no ser comparables.

## Límites conocidos

- Las reglas heredadas sin categoría OWASP en el catálogo no reciben el cambio de ninguna categoría. Solo se controlan regla por regla.
- Los cambios por categoría en la interfaz piden confirmación (con la cantidad de reglas que abarcan) cuando el estado es «deshabilitada» o «bloqueante». La confirmación es de la interfaz: la API acepta el cambio directo.

## Cómo se reconoce el `ruleId` del SARIF

El estado solo se aplica si el `ruleId` es exactamente el id del catálogo o ese id con un prefijo que el motor agrega según la ruta del archivo de reglas: `reglas.` (`/reglas/omega-flujos.yml`), `reglas.owasp.`, `reglas.llm.`, `reglas.auth.` (directorios de Opengrep) y `salida.` (archivos que el Core escribe en `/salida` para Semgrep). Opengrep convierte el directorio de la ruta en puntos y descarta el nombre del archivo; el prefijo se verificó ejecutando Opengrep con esa disposición. Un `ruleId` ajeno que solo comparte el sufijo no hereda ningún estado, tampoco «deshabilitada».

## API y permisos

`GET /api/controles/reglas` (permiso `leer`) con filtros `motor`, `lenguaje`, `owasp`, `estado`, `q`, `limit` (máximo 200) y `offset`. `PATCH /api/controles/reglas` (permiso `ajustes`, CSRF) con `{ambito, clave, estado|null, severidad?}`; cada cambio queda en la auditoría como `ajustes.reglas`. El cambio y su registro de auditoría se escriben en la misma transacción: si la auditoría falla, el cambio se deshace y el PATCH devuelve error.
