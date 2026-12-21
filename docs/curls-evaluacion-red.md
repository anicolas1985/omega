# Pruebas curl en la evaluación: política de red

Este documento es para el equipo de plataforma. Explica dónde corren las pruebas curl de una evaluación, qué tráfico nuevo generan y qué hay que habilitar para usarlas. Con la función sin uso (ninguna prueba cargada) no hay tráfico nuevo y este documento no exige ningún cambio.

## Dónde corren y por qué

| Componente | Qué hace con las pruebas curl | Lee la bóveda | Sale a los hosts de las pruebas |
|---|---|---|---|
| Job de motor (escaneo) | Nada. Sigue sin egress ni bóveda. | No | No |
| Worker | Después de `run_dag`, si hay pruebas aplicables, hace un `POST /internal/curls/{eid}` al Core con la credencial de la evaluación. | No | No |
| Core | Ejecuta las pruebas (`omega/curls/evaluacion.py`), lee la bóveda y guarda los resultados en `curl_resultados`. | Sí (es el único) | Sí |

Se eligió el Core porque ya es el único que lee la bóveda y el Worker no debe ver secretos. Los Jobs de motores y su admisión no cambian.

Las pruebas se ejecutan con el límite de 2 pruebas en paralelo, 120 s por prueba y 600 s en total por evaluación. Lo que no alcanza a arrancar queda como error, no como cumplido.

## Qué tiene que permitir plataforma

### 1. Worker hacia Core (puerto 8080)

El Worker necesita llegar al Service `omega-core` en el puerto TCP 8080 (la dirección que ya usa para `core_url`).

- Kubernetes: hoy `allow-trusted-transfer-to-core` solo admite ingreso desde los Pods `omega-role: transfer` del namespace `omega-exec`, y `omega-worker-kubeapi` solo da al Worker salida al kube-apiserver. Hay que sumar (sin reemplazar) una entrada en el Core desde `app: omega-worker` y una salida del Worker hacia `app: omega-core` en el 8080.
- Docker Compose: el Worker está en la red `control` y el Core en `frontal` y `transferencia`. Hay que conectarlos en una red común (por ejemplo, sumar `control` al Core).

Si esto no se habilita, la evaluación no falla: cada prueba queda con veredicto `error` ("No se pudo pedir la ejecución al Core"), la evaluación sale como parcial y el hallazgo informativo lo deja a la vista.

### 2. Core hacia los hosts declarados

Salida del Core, solo a los hosts que el admin declara. La lista maestra son los hosts permitidos globales (Ajustes, `POST /api/curls/ajustes`); cada prueba usa un subconjunto. Plataforma debe permitir al Core, por cada host global:

- Resolución DNS del nombre (en Cilium, la regla `dns` con `matchName` o `matchPattern` del host).
- TCP al puerto del host: 443 para https, el declarado para http (80 u otro).

El patrón es el de `core-defectdojo-egress.yaml` y `core-inteligencia-egress.yaml`: una `CiliumNetworkPolicy` más, que se suma a las existentes. Ejemplo para `api.ejemplo.test`:

```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: omega-core-curls
  namespace: omega-system
spec:
  endpointSelector:
    matchLabels:
      app: omega-core
  egress:
    - toEndpoints:
        - matchLabels:
            k8s:io.kubernetes.pod.namespace: kube-system
            k8s-app: kube-dns
      toPorts:
        - ports: [{port: "53", protocol: ANY}]
          rules:
            dns:
              - matchName: api.ejemplo.test
    - toFQDNs:
        - matchName: api.ejemplo.test
      toPorts:
        - ports: [{port: "443", protocol: TCP}]
```

No se debe abrir egress general (`0.0.0.0/0`): la política de red es el segundo control, después del cliente propio de OMEGA, que ya rechaza cualquier host que no esté declarado, las IP internas, la metadata de la nube y las redirecciones a hosts no permitidos.

### 3. Destinos internos

Un host que resuelve a una IP interna solo se alcanza si además figura en `OMEGA_DESTINOS_INTERNOS` (decisión D4 del diseño). La política de red tiene que permitir ese destino por separado.

## Qué no cambia

- Ningún manifiesto de `infra/k8s/` ni `docker/compose.yaml` se modificó con este cambio: lo de arriba es lo que plataforma activa cuando decide usar la función.
- Los Jobs de motores siguen sin red ni bóveda. No se relaja la admisión (`policies/`).
- El SIEM no cambia. La ejecución se audita en el registro de auditoría con la acción `curls.evaluacion` (texto libre, sin evento de seguridad nuevo).
