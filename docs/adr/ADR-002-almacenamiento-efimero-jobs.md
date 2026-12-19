# ADR-002: Almacenamiento efímero de los Jobs de motores

**Estado:** Propuesto (2026-12-19)
**Fecha:** 2026-12-19
**Decide:** responsable del repositorio OMEGA

## Contexto

Prod (`omega-exec`) y DESA (`omega-exec-desa`) corren en un solo nodo, `behemoth`, que tiene unos 6 GiB de
`ephemeral-storage` asignable. Cada Job de motor pedía 2 GiB (`omega/kube.py`). El scheduler reserva por lo que
se pide, no por lo que se usa: con dos o tres Jobs en curso el nodo queda lleno, aunque CPU (35 %) y memoria (13 %)
estén holgadas.

Síntoma (19/12/2026): desde el merge de #345 el smoke de DESA falla en `gitleaks`. El pod `prepare` queda
`Pending` con `Insufficient ephemeral-storage` porque dos evaluaciones de prod tenían Jobs esperando nodo. El
Worker lo informa como «No hay nodo apto para ejecutar el Pod · pod:Unschedulable».

Uso real de un Job:
- raíz de solo lectura (`readOnlyRootFilesystem: true`);
- datos del repositorio y resultados en el PVC propio de la evaluación;
- `/tmp` como `emptyDir` con `sizeLimit: 512Mi`;
- logs del contenedor (poco volumen).

## Opciones consideradas

| Opción | Qué implica |
|---|---|
| A. Dejar 2 GiB y agrandar el disco del nodo | Arregla el fondo, pero depende del servidor y no tiene fecha. Mientras tanto DESA sigue en rojo. |
| B. Pedir lo que el Job usa de verdad (768 MiB) | Cambio de una línea. Entran unos 6 Jobs a la vez en vez de 2. El límite de 8 GiB queda igual. |
| C. Separar prod y DESA en nodos distintos | Aislamiento real, pero exige otro nodo. |

## Decisión

Adoptar **B** ahora (PR #348) y planificar **A** como mejora del servidor. **C** queda para cuando haya un
segundo nodo.

## Consecuencias

- El pedido refleja el uso: 512 MiB de `/tmp` más margen para logs.
- Si un motor llegara a escribir más fuera de `/tmp` o del PVC, el límite de 8 GiB lo sigue permitiendo, pero el
  nodo podría desalojar el pod si el disco se llena. La raíz de solo lectura hace improbable ese caso.
- Prod y DESA siguen compartiendo el nodo: una evaluación grande de prod (Full Test) todavía puede demorar el
  smoke de DESA, aunque ya no bloquearlo con solo dos evaluaciones.
- Prod recibe el cambio cuando `desa` pase a `main`.

## Plan

1. Fusionar #348 en `desa` y confirmar el smoke verde.
2. Pasar `desa` a `main` para que prod deje de trabar sus propios Jobs.
3. Ampliar el disco de `behemoth`, o mover `/var/lib/kubelet` y containerd a un disco mayor, antes del Full Test
   y de cargar las bases offline.
