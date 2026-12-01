# Ciclo de los PR

Este documento fija cómo se trabaja un cambio en OMEGA, desde la rama hasta el despliegue. Existe porque los últimos fallos del pipeline vinieron de merges hechos antes de que terminara el CI, de ramas que quedaron sin borrar y de cambios de varias cosas mezcladas en un solo PR.

## 1. Una rama, un cambio

- Cada cambio va en la rama de trabajo asignada (`claude/zealous-cray-sdfvho`), no en ramas nuevas. Si hay que aislar un cambio, se usa un PR desde esa rama después de mergear el anterior.
- No se crean ramas de prueba en el remoto. Lo que se prueba, se prueba en local.
- Después de mergear, la rama se reinicia desde `main` (no se fuerza ningún push).

## 2. Abrir el PR

- Todo PR nace en **borrador**. Se pasa a "listo para revisión" solo cuando el CI del último commit está en verde.
- El título sigue el formato `tipo(ámbito): descripción` (por ejemplo `fix(worker): ...`).
- El cuerpo tiene: qué cambia, qué no cambia, pruebas y si despliega o no.

## 3. Antes de mergear

- Todos los checks del último commit están en verde, no solo `probar`.
- Si un check falla por infraestructura (cosign, descargas externas), se documenta en el PR y se decide con el responsable. No se mergea con un check rojo sin decisión explícita.
- Un PR que toca `omega/`, `tests/`, `Dockerfile` o `infra/` despliega a producción al mergear. Por eso se mergea uno por vez y con el despliegue anterior terminado.

## 4. Después de mergear

- La rama de trabajo se borra o se reinicia desde `main`. Ninguna rama extra queda en el remoto.
- Si el despliegue falla, el PR siguiente no se mergea hasta entender la causa.
- Los pendientes que salen del PR se registran en `docs/ESTRATEGIA_ANALISIS.md` (sección 6), no en comentarios sueltos.

## 5. Configuración de GitHub que tiene que estar activa

Estas opciones están en Settings del repo y no se pueden fijar desde el código:

- **Borrar automáticamente las ramas de los PR mergeados** (Settings → General → Pull Requests).
- **Compuerta de CI:** regla de rama para `main` con el check `probar` requerido antes de mergear.
- **Admins sin bypass** de la compuerta, salvo que se decida otra cosa de forma explícita.

## 6. Limpieza periódica

- Pods en `Error` y `Evicted` en el clúster: se borran al cerrar cada despliegue con el comando de `docs/ESTRATEGIA_ANALISIS.md`, sección 6.
- Ramas huérfanas en el remoto: se revisan al cerrar cada semana, y se borran desde GitHub.
