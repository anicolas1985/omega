# OMEGA v2 - Transicion GitOps y limpieza controlada

## Estado verificado en main, 22/11/2026

- `ops/v2/argocd-aplicaciones.yaml` declara dos Applications: `omega-ux-preview` y `omega-v2-runner`, ambas en `omega-poc`. No son el Core v2 completo.
- `.github/workflows/restaurar-omega-v2.yml` sigue en uso y tuvo una ejecucion exitosa el 22/11/2026.
- `.github/workflows/imagen.yml` sigue construyendo y validando OMEGA legacy. NO retirar hasta sustitucion verificada.
- PR #17 (`feature/omega-v2-cancelacion-cooperativa`) sigue abierta: no borrar la rama ni perder sus cambios.
- La estrategia para motores pasa a upstream-first, con validacion de procedencia, version/digest y compatibilidad antes de adoptar una imagen externa.

## Preparacion nueva (esta rama)

- `ops/v2/argocd-applicationset-next.yaml`: AppProject `omega-v2-next` y un ApplicationSet que genera las aplicaciones `omega-system`, `omega-exec`, `omega-bases`.
- `infra/k8s/omega-{system,exec,bases}`: solo politicas de red default-deny; no existen Deployments de Core, Worker, Bases ni Job runners en esas rutas.
- La sincronizacion de las tres Applications es manual y sin prune. El ApplicationSet no sustituye las Applications actuales.
- `CreateNamespace=true` crea cada namespace cuando la Application se sincroniza por primera vez, si el controlador tiene los permisos adecuados.
- Al aplicar el ApplicationSet **no se despliega OMEGA v2 funcional**; es infraestructura preparatoria.

## Condiciones antes de promover o eliminar legacy

1. Construir y probar P-01 UX, P-02 Backend con Core/Worker/Procesamiento y P-03 Bases o reemplazo upstream. El Core v2 actualmente no esta integrado end-to-end.
2. Crear un unico catalogo/lock de imagenes efectivamente consumido por CI y runner, sin duplicar listas manuales. Validar digests, licencias, firmas/procedencia cuando existan, SBOM, vulnerabilidades y funcionamiento offline.
3. Resolver el acceso entre namespaces: un PVC es namespaced. No migrar `omega-datos` ni borrar historiales sin respaldo verificado y una estrategia de artefactos/estado.
4. Definir NetworkPolicies de acceso minimo y probar CNI y admision para `omega-exec`. Las tres politicas default-deny bloquearan trafico de nuevos Pods hasta definir las excepciones.
5. Integrar y probar permisos del Worker solo sobre `omega-exec`; los motores no deben tener token de API y deben tener filesystem no privilegiado.
6. Pasar pruebas automatizadas, smoke end-to-end, ejecucion/cancelacion/recuperacion, rollback y evidencia de que las evaluaciones historicas son accesibles.
7. Solo despues de aprobar el cutover: desactivar workflows y manifiestos legacy, eliminar ramas fusionadas o abandonadas, revisar retencion de runs/artifacts/logs y retirar recursos de Kubernetes que no tengan propietarios.

## Limpieza de GitHub

- Se retira `.github/workflows/ux-preview-aplicar.yml` y el bootstrap antiguo `ops/ux-preview/` **solo de main mediante esta propuesta**: activaba una preview desde la rama `feature/omega-v2-ux` y ya existe el camino actual de restauracion de v2 desde main. No modifica el contenido de esa rama.
- Mantener `ux-v2.yml`, `ux-visual.yml` y `motores-v2.yml` hasta consolidar CI/QA de UX y motores en el pipeline upstream-first.
- No borrar ejecuciones, artifacts, releases ni logs existentes sin clasificacion y retencion acordada. GitHub conserva historiales independientemente de retirar un workflow del repositorio.
- No reescribir historia Git ni usar force-push para simular limpieza. Eso rompe referencias y no es un mecanismo adecuado de retencion.

## Promocion

1. Revisar y fusionar esta rama cuando pasen las validaciones de manifiestos.
2. Aplicar manualmente `ops/v2/argocd-applicationset-next.yaml` con credenciales autorizadas.
3. Revisar las tres Applications generadas; sincronizar solo si se desea crear namespaces con sus politicas de denegacion.
4. Mantener `omega-poc`, OMEGA legacy y PVCs intactos hasta completar la nueva plataforma y verificar el cutover.

**Importante:** este cambio es una preparacion no destructiva. No implica haber aplicado recursos en Ganimede ni haber desplegado la plataforma final.
