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

## API y permisos

`GET /api/controles/reglas` (permiso `leer`) con filtros `motor`, `lenguaje`, `owasp`, `estado`, `q`, `limit` (máximo 200) y `offset`. `PATCH /api/controles/reglas` (permiso `ajustes`, CSRF) con `{ambito, clave, estado|null, severidad?}`; cada cambio queda en la auditoría como `ajustes.reglas`.
