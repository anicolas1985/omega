# OMEGA v2 · Vista previa UX (aislada)

La nueva UX está disponible en **/v2**, sin reemplazar la aplicación OMEGA 1.5.6.

## Seguridad del entorno

- Se ejecuta como Deployment independiente `omega-ux-preview`, dentro de `omega-poc`.
- Su imagen queda fijada por digest SHA-256 generado y validado por GitHub Actions.
- Comparte **el mismo PVC** `omega-datos` de OMEGA 1.5.6, montado en **solo lectura**.
- No inicia el programador ni herramientas de escaneo. Su servidor rechaza todos los POST con HTTP 403.
- Contenedor sin root, sin privilegios, sin filesystem modificable y sin token de ServiceAccount.
- No hay Service público ni Ingress; el acceso será mediante `kubectl port-forward`.
- NetworkPolicy deniega acceso entrante desde otros Pods al preview; el port-forward usa el canal de Kubernetes.
- El despliegue GitOps queda bajo otra `Application` Argo CD (`omega-ux-preview`) y usa el proyecto existente `omega-poc`, **sin auto-sync**.
- Las páginas de informes existentes continúan aisladas con CSP de sandbox y no se regeneran durante la preview.

## Qué funciona

Panel de Seguridad con métricas calculadas de la última fotografía disponible por repositorio, agrupación por producto **solo cuando existe mapeo explícito**, evaluación, filtros de hallazgos, enlaces de evidencia/informes/arquitectura, administración (navegación) y visualizaciones SVG.

## Qué no se debe interpretar

- El porcentaje de repositorios con fotografías **no es cobertura de controles**; ningún hallazgo implica riesgo inexistente.
- Las fechas, prioridades y conteos no son valores de ejemplo; se leen de OMEGA 1.5.6.
- El componente institucional y las aprobaciones/publicaciones SAE todavía no existen en el modelo anterior. La UX lo muestra explícitamente.
- Las acciones operativas desde esta preview abrirán vistas anteriores, pero no permitirán escrituras; las operaciones siguen disponibles en el Deployment original `omega`.
- No exponer por Ingress hasta implementar identidad SSO, autorización y controles de acceso sobre datos sensibles.

## Activación

1. Verificar éxito del workflow `OMEGA v2 UX Preview` y que la imagen en `infra/k8s/omega-ux-preview/deployment.yaml` coincide con el digest verificado.
2. Desde un checkout de `feature/omega-v2-ux` en Ganimede, ejecutar:
   `kubectl --context k3d-security-lab apply -f ops/ux-preview/application.yaml`
3. En Argo CD, sincronizar **únicamente** la aplicación `omega-ux-preview`.
4. Verificar:
   `kubectl -n omega-poc rollout status deployment/omega-ux-preview --timeout=300s`
5. Abrir por túnel local:
   `kubectl -n omega-poc port-forward deployment/omega-ux-preview 18081:8080`
   luego `http://127.0.0.1:18081/v2`.

## Reversión

Eliminar solo la Application `omega-ux-preview` y sus recursos gestionados. **No borrar PVC `omega-datos`** ni la Application `omega-poc`.
