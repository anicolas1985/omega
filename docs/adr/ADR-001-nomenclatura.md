# ADR-001: Nomenclatura única de ambientes y componentes

**Estado:** Aceptado (2026-12-19)
**Fecha:** 2026-12-19
**Decide:** responsable del repositorio OMEGA

## Contexto

Producción y DESA son iguales en arquitectura (mismos componentes, recursos, redes y permisos; el overlay de DESA
se genera desde los manifiestos de producción). Los nombres, en cambio, usan tres vocabularios distintos para el
mismo ambiente y arrastran versiones viejas:

| Concepto | Nombres en uso hoy |
|---|---|
| Ambiente de desarrollo | `desa` (rama, `OMEGA_ENTORNO`, AppProject `omega-desa`, ApplicationSet `omega-v2-desa`), `dev` (namespaces `omega-dev-*`, app `omega-dev`, overlay `omega-dev.yaml`, roles `*-dev`) |
| Producción | `produccion` (`OMEGA_ENTORNO`), `main` (rama), `next` (ApplicationSet `omega-v2-next`), sin sufijo (namespaces `omega-system`/`omega-exec`) |
| Versión del producto | `v2` (deployments, imagen `omega-v2-backend`, 375 referencias), `v3` (id HTML, ruta `/v3`, 104 referencias), `omega3` (proxy SSH), `cleanbreak` (grupo de concurrencia) |

Consecuencias: cuesta saber a qué ambiente pertenece un recurso, las búsquedas fallan (`desa` no encuentra
`omega-dev-system`) y "v2/v3/next" ya no significan nada: el paquete se renombró a `omega` y no conviven versiones.

Restricciones:
- Namespaces, PVC y selectores de Deployment no se renombran en sitio: hay que crear los nuevos y migrar datos.
- Argo corre con `prune: false`: renombrar una app deja la vieja y sus recursos; hay que borrarlos a mano.
- `omega-v2-backend` está fijado por digest en `omega/engines.py`, los lock y `tests/test_registro.py`.
- Producción no tiene ventana de corte definida.

## Decisión

Adoptar la **opción B**: una convención única y renombrar primero lo que no tiene estado. Lo que tiene estado
se renombra solo en DESA, y en producción solo si hay ventana.

Convención:
1. **Ambientes:** `prod` y `desa`, siempre en ese texto. `dev` y `next` dejan de usarse.
2. **Sufijo de ambiente:** los recursos de DESA llevan `-desa`. Los de producción no llevan sufijo, igual que hoy.
   Ejemplos: `omega-system` / `omega-system-desa`, `omega-exec` / `omega-exec-desa`.
3. **Sin versión en los nombres:** `omega-core`, `omega-worker`, imagen `omega-backend`. La versión va en
   etiquetas (`app.kubernetes.io/version`) y en el digest, no en el nombre.
4. **Workflows:** `omega · <tipo>: <qué hace>`.
5. **Todo en minúscula:** nombres de recursos, apps de Argo, workflows y valores de configuración.

## Opciones consideradas

### Opción A: renombrar todo de una vez, en los dos ambientes
| Dimensión | Evaluación |
|---|---|
| Complejidad | Alta: namespaces, PVC, deployments, imagen, locks y Argo a la vez |
| Costo | Corte en producción con migración de `omega-v2-state` y `omega-v2-inputs` |
| Riesgo | Alto: un error deja producción sin datos o sin despliegue |
| Resultado | Nombres coherentes en todos lados |

**A favor:** queda todo resuelto. **En contra:** exige ventana de producción y toca la base de datos del producto.

### Opción B: convención única, por fases según riesgo (recomendada)
| Dimensión | Evaluación |
|---|---|
| Complejidad | Baja en fase 1, media en fase 2 |
| Costo | Sin corte en producción hasta la fase 3, que es opcional |
| Riesgo | Bajo: lo que tiene estado se prueba primero en DESA |
| Resultado | Coherente en Argo, workflows y DESA; producción conserva nombres viejos hasta la fase 3 |

**A favor:** cada fase se puede promover sola con PASS TO MAIN. **En contra:** durante un tiempo conviven nombres viejos y nuevos en producción.

### Opción C: no renombrar, solo documentar un glosario
| Dimensión | Evaluación |
|---|---|
| Complejidad | Nula |
| Costo | Nulo |
| Riesgo | Nulo hoy; la confusión sigue y crece con cada recurso nuevo |

**A favor:** no rompe nada. **En contra:** no resuelve el problema; solo lo explica.

## Análisis

El costo de renombrar no está en la cantidad de referencias sino en el estado: los nombres de Argo y de los
workflows se cambian con un PR, los namespaces y volúmenes requieren migrar datos. B separa esas dos cosas.
DESA tiene datos descartables (un usuario y escaneos de prueba), así que es el lugar para ensayar la migración
de namespaces antes de decidir si se repite en producción. C se descarta porque la confusión crece con cada recurso
nuevo: una búsqueda por `desa` no encuentra `omega-dev-*`.

## Consecuencias

- Más fácil: saber a qué ambiente pertenece un recurso por su nombre; buscar todo lo de DESA con `desa`.
- Más difícil: durante las fases 1 y 2 producción y DESA usan patrones distintos para namespaces y deployments.
- A revisar: si la fase 3 vale la pena una vez hecha la fase 2.

## Plan

### Fase 1: sin estado, sin corte (un PR a desa)
1. [x] AppProject y ApplicationSet `omega-v2-next` → `omega-prod`; ApplicationSet `omega-v2-desa` → `omega-desa`; app `omega-dev` → `omega-desa`.
2. [x] `OMEGA_ENTORNO`: `produccion` → `prod`. El código solo compara contra `desa`, así que el valor viejo sigue funcionando.
3. [x] Grupo de concurrencia `omega-v2-cleanbreak` → `omega-ci-cd`; nombres de workflows en minúscula.
4. [x] Al promover a main: borrar en Argo los ApplicationSet y el AppProject viejos (`omega-v2-next`, `omega-v2-desa`).
   Tienen `preserveResourcesOnDeletion: true` y las apps no tienen finalizers: se borran las Applications, no los recursos,
   y el ApplicationSet nuevo las vuelve a crear con el mismo nombre. Hasta borrarlos, los dos ApplicationSet reclaman las mismas apps.

### Fase 1b: acceso SSH (requiere el servidor)
1. [x] Proxy SSH `omega3` → `omega` e id HTML `omega-v3` → `omega`, en el mismo cambio: el proxy inyecta `data-ssh` buscando ese id.
2. [x] No había servicios del proxy activos en el servidor; `activar-core-local.sh` ya instala `omega-acceso@omega`, `omega-web@omega` y `omega-port-forward`. Antes, reinstalar los servicios `omega-acceso@omega3` y `omega-web@omega3` con el nombre nuevo
   (`ops/omega/activar-core-local.sh`). Cambia el socket y por lo tanto el comando del túnel.

### Fase 2: DESA con estado (ventana en DESA)
1. [x] Namespaces `omega-dev-system` / `omega-dev-exec` → `omega-system-desa` / `omega-exec-desa`, con respaldo y restauración del estado.
2. [x] Roles, cuotas y políticas `*-dev` → `*-desa`; overlay `omega-dev.yaml` → `omega-desa.yaml`.
3. [x] Volver a cargar el usuario admin de DESA si la restauración no lo conserva.

### Fase 3 (opcional): producción con estado
1. [x] Deployments `omega-v2-core` / `omega-v2-worker` → `omega-core` / `omega-worker`; imagen `omega-v2-backend` → `omega-backend` (locks y `test_registro.py`).
2. [ ] Solo con ventana de corte y respaldo verificado de `omega-v2-state`.
3. [ ] Riesgo al promover: con `prune: false`, Argo crea los Deployments nuevos sin borrar los viejos, y los dos Core montarían
   el mismo volumen de estado. Antes de promover hay que bajar a 0 los Deployments viejos de producción, y borrarlos después.
   Por eso esta fase va en un PR propio que se mergea a desa solo cuando hay ventana: mientras esté en desa, cualquier
   pass to main la lleva a producción.
4. [x] Las imágenes de los motores (`omega-v2-cdxgen`, `omega-v2-semgrep`, …) conservan su nombre: renombrarlas exige
   reconstruir y volver a fijar cada una. Los patrones de imagen aceptan `omega-<nombre>` y `omega-v2-<nombre>`.
5. [x] Los volúmenes `omega-v2-state` y `omega-v2-inputs` conservan su nombre: renombrarlos exige copiar los datos.
