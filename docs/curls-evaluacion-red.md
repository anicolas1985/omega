# Pruebas curl en la evaluación: política de red

Este documento es para el equipo de plataforma. Explica dónde corren las pruebas curl de una evaluación, qué tráfico nuevo generan y qué hay que habilitar para usarlas. Con la función sin uso (ninguna prueba cargada) no hay llamadas nuevas del Worker al Core ni salidas del Core.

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

- Kubernetes: `infra/k8s/omega-system/worker-core-red.yaml` (incluido en el `kustomization.yaml` de `omega-system`, y por lo tanto en el overlay corporativo y, regenerado, en `infra/overlays/desa/omega-desa.yaml`) suma, sin reemplazar nada, dos `NetworkPolicy`: `allow-worker-to-core` (ingreso al Core solo desde `app: omega-worker`, TCP 8080) y `omega-worker-to-core` (salida del Worker solo hacia `app: omega-core`, TCP 8080). No abren egress general ni otro puerto. El Worker usa la IP del Service (`core_service_url`), así que no necesita DNS.
- Docker Compose: `docker/compose.yaml` define la red interna `worker-core` con el Core y el Worker (`http://core:8080`). El proxy del socket de Docker sigue solo en `control`: el Core no llega a él.
- Si el clúster usa solo políticas Cilium para el namespace y no aplica las `NetworkPolicy` de Kubernetes, el equivalente es:

```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: omega-worker-core
  namespace: omega-system
spec:
  endpointSelector:
    matchLabels:
      app: omega-worker
  egress:
    - toEndpoints:
        - matchLabels:
            app: omega-core
      toPorts:
        - ports: [{port: "8080", protocol: TCP}]
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: omega-core-desde-worker
  namespace: omega-system
spec:
  endpointSelector:
    matchLabels:
      app: omega-core
  ingress:
    - fromEndpoints:
        - matchLabels:
            app: omega-worker
      toPorts:
        - ports: [{port: "8080", protocol: TCP}]
```

Si esto no se habilita, la evaluación no falla: cada prueba queda con veredicto `error` ("No se pudo pedir la ejecución al Core"), la evaluación sale como parcial y el hallazgo informativo lo deja a la vista. El Worker conecta con un timeout de 10 s y reintenta una vez ante un error de conexión (nunca ante un timeout de lectura, para no duplicar la ejecución), de modo que una política que descarta paquetes cuesta unos 22 s por evaluación y no los minutos del kernel. La espera de la respuesta se corta en segundos si la evaluación se cancela o el Worker se apaga.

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

- Los Jobs de motores siguen sin red ni bóveda. No se relaja la admisión (`policies/`).
- La salida del Core hacia los hosts declarados (punto 2) no se incluye en los manifiestos: depende de los hosts de cada organización y la declara plataforma.
- El SIEM no cambia. La ejecución se audita en el registro de auditoría con la acción `curls.evaluacion` (texto libre, sin evento de seguridad nuevo).
