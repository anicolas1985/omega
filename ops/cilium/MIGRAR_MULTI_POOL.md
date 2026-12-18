# Migrar Cilium de cluster-pool a multi-pool (producción 10.0.0.0/24, desarrollo 254.253.252.0/24)

Estado de partida (behemoth, un nodo): Cilium 1.20.6, `ipam=cluster-pool` con `10.0.0.0/8` y máscara 24, túnel VXLAN.
**Corta el servicio unos minutos**: Cilium se reinicia y todos los pods se recrean con IP nueva.

## Antes
1. Ventana de mantenimiento acordada. Nada desplegándose (sin sincronizaciones de Argo CD en curso).
2. Respaldar la configuración: `kubectl -n kube-system get cm cilium-config -o yaml > cilium-config.bak.yaml` y
   `cilium config view > cilium-values.bak.txt`.
3. Respaldar el estado de OMEGA (`ops/omega/respaldar-estado.sh`).

## Aplicar
1. Crear los pools: `kubectl apply -f ops/cilium/pools.yaml`
2. Cambiar el modo IPAM conservando el resto de valores:
   `cilium upgrade --reuse-values --set ipam.mode=multi-pool`
   (si el chart exige más valores, ver la guía oficial de migración a multi-pool de la versión instalada).
3. Recrear los pods para que tomen IP del pool: `kubectl delete pods -A --all` salvo `kube-system`, o
   `kubectl rollout restart` por namespace.

## Verificar
- `kubectl get pods -A -o wide`: producción en `10.0.0.x`.
- Pod de prueba en `omega-dev`: IP `254.253.252.x` y salida a internet (`curl https://github.com`).
- `kubectl -n argocd get applications`: todo `Synced` y `Healthy`.

## Volver atrás
`cilium upgrade --reuse-values --set ipam.mode=cluster-pool` y recrear los pods.
