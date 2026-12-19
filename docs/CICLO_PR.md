# Ciclo de los PR

Este documento fija cómo se trabaja un cambio en OMEGA, desde la rama hasta el despliegue. Existe porque los últimos fallos del pipeline vinieron de merges hechos antes de que terminara el CI, de ramas que quedaron sin borrar y de cambios de varias cosas mezcladas en un solo PR.

## 1. Una rama, un cambio

- Cada cambio va en una rama creada desde `desa` y entra por PR a `desa`. Nunca se abren PR a `main` (ver `AGENTS.md`).
- No se crean ramas de prueba en el remoto. Lo que se prueba, se prueba en local.
- `main` solo se actualiza con el flujo **pass to main** (`.github/workflows/pass-to-main.yml`), que promueve lo que está en `desa`.

## 2. Abrir el PR

- Todo PR nace en **borrador**. Se pasa a "listo para revisión" solo cuando el CI del último commit está en verde.
- El título sigue el formato `tipo(ámbito): descripción` (por ejemplo `fix(worker): ...`).
- El cuerpo tiene: qué cambia, qué no cambia, pruebas y si despliega o no.

## 3. Antes de mergear

- Todos los checks del último commit están en verde, no solo `probar`.
- Si un check falla por infraestructura (cosign, descargas externas), se documenta en el PR y se decide con el responsable. No se mergea con un check rojo sin decisión explícita.
- Un PR que toca `omega/`, `tests/`, `Dockerfile` o `infra/` construye una imagen y la despliega en desarrollo (`:8443`) al mergear en `desa`. Producción cambia recién con pass to main. Por eso se mergea uno por vez y con el despliegue anterior terminado.

## 4. Después de mergear

- La rama de trabajo se borra o se reinicia desde `desa`. Ninguna rama extra queda en el remoto.
- Si el despliegue falla, el PR siguiente no se mergea hasta entender la causa.
- Los pendientes que salen del PR se registran en `docs/ESTRATEGIA_ANALISIS.md` (sección 6), no en comentarios sueltos.

## 5. Configuración de GitHub que tiene que estar activa

Estas opciones están en Settings del repo y no se pueden fijar desde el código:

- **Borrar automáticamente las ramas de los PR mergeados** (Settings → General → Pull Requests).
- **Compuerta de CI:** regla de rama para `main` con los checks `probar` y `origen-desa` requeridos antes de mergear (ver `ops/desa/README.md`).
- **Admins sin bypass** de la compuerta, salvo que se decida otra cosa de forma explícita.

## 6. Limpieza periódica

- Pods en `Error` y `Evicted`: en `omega-system` y `omega-exec` los borra el CronJob de `omega-hygiene` cada 30 minutos. En `argocd` y `defectdojo` se borran a mano con el comando de `docs/ESTRATEGIA_ANALISIS.md`, sección 6.
- Ramas huérfanas en el remoto: se revisan al cerrar cada semana, y se borran desde GitHub.
