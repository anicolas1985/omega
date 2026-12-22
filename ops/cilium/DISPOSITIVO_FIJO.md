# Fijar el dispositivo de red de Cilium (nodo con Wi-Fi)

Estado aplicado en behemoth: Cilium 1.20.6, `kube-proxy-replacement=true`, túnel VXLAN, salida por Wi-Fi (`wlp0s20f3`).

## Síntoma
Con `devices: ""` Cilium detecta la placa solo. En el Wi-Fi la detección la pierde (quedan solo `127.0.0.1`/`::1`),
el agente registra `direct routing device required but not configured` y se reinicia (sale con código 0).
Cada reinicio recarga BPF en la placa y la red del equipo se corta de forma intermitente.

## Aplicar
1. Respaldar: `kubectl -n kube-system get cm cilium-config -o yaml > cilium-config.bak.yaml`.
2. `cilium upgrade --reuse-values --set devices=wlp0s20f3 --set nodePort.directRoutingDevice=wlp0s20f3`
   Reinicia el agente una vez (corte breve de red del clúster y del Wi-Fi).

## Verificar
- `kubectl -n kube-system get cm cilium-config -o yaml | grep -E 'devices|direct-routing-device'`: ambos en `wlp0s20f3`.
- `kubectl -n kube-system get pods -l k8s-app=cilium`: reinicios en 0 durante horas.
- `kubectl -n kube-system logs ds/cilium | grep -c 'direct routing device required'`: 0.

## Mantener
- Si el nodo pasa a cable (`enp0s31f6`) u otra placa, repetir con el nombre nuevo.
- Al reinstalar Cilium, volver a aplicar. `--reuse-values` (como en [MIGRAR_MULTI_POOL.md](MIGRAR_MULTI_POOL.md)) lo conserva.

## Volver atrás
`cilium upgrade --reuse-values --set devices="" --set nodePort.directRoutingDevice=""`
