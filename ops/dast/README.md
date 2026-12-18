# Validación dinámica en pod efímero

Corre la aplicación en un pod sellado (sin red), ejecuta comprobaciones contra ella desde un arnés
dentro del mismo pod y deja un resultado por hallazgo: **validado**, **descartado** o **no probado**.

## Qué garantiza
- El pod vive en `omega-dast`, con `default-deny` de ingreso y egreso y PodSecurity `restricted`.
- El arnés comprueba el sellado antes de correr nada. Si algún destino de internet o el Core responde,
  no ejecuta ninguna comprobación: cada hallazgo queda como **no probado**, con la causa.
- Sin token de Kubernetes, sin secretos, raíz de solo lectura, límites de CPU, memoria y almacenamiento.
- El Job tiene límite de 900 s y se borra 10 minutos después de terminar.

## Qué no cubre
- Dependencias externas (base de datos, identidad, servicios): no están disponibles en el pod. Esas
  rutas quedan como no probadas o descartadas según el plan. Hay que simularlas dentro de la imagen.
- Que el contenido de la aplicación haga algo dañino dentro del pod: el sellado protege el clúster,
  no lo que corre adentro.

## Plan
Ver `plan-ejemplo.json`. Cada comprobación tiene:
- `hallazgo`: el id que muestra OMEGA.
- `metodo` (`GET` o `POST`) y `ruta` relativa que empieza con `/`. No se aceptan URLs con esquema.
- `confirma`: condiciones que tienen que cumplirse para **validar**. Si alguna no se cumple, **descarta**.
  Acepta `estado` (código HTTP) y `contiene` (texto en la respuesta).

## Despliegue (lo ejecuta una persona con acceso a el entorno de despliegue)
```bash
kubectl apply -k infra/k8s/omega-dast

kubectl -n omega-dast create configmap dast-arnes --from-file=arnes.py=ops/dast/arnes.py
kubectl -n omega-dast create configmap dast-plan --from-file=plan.json=RUTA_AL_PLAN.json

# Editar infra/k8s/omega-dast/job-validacion.yaml: imagen de la aplicación con digest,
# comando de arranque, digest de python:3.13-slim y el commit.
kubectl apply -f infra/k8s/omega-dast/job-validacion.yaml
```

## Leer el resultado
```bash
kubectl -n omega-dast get pods -w                     # ver el pod mientras corre
kubectl -n omega-dast logs job/dast-validacion -c arnes # resultados en JSON
```
El Job termina en `Failed` por el límite de tiempo: es lo esperado, porque la aplicación no termina sola.
El resultado está en los logs del arnés, no en el estado del Job.

## Códigos de salida del arnés
- `0`: corrió. Cada hallazgo tiene su veredicto.
- `3`: la red no estaba sellada. No se ejecutó ninguna comprobación.
- `2`: el plan es inválido.
