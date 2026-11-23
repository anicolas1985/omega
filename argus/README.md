# ARGUS dentro de OMEGA

**ARGUS es un producto para Blue dentro del repositorio `anicolas1985/omega`, con despliegue GitOps independiente desde `main`.**
No utiliza el repositorio `security-platform`. No cambia los servicios ni los pipelines de OMEGA.

## Estado
MVP inicial **funcional local**: API de salud, RBAC básico, catálogo de casos de uso, inventario esperado y observaciones con evidencia en SQLite. Las herramientas comunitarias y la emisión AD CS **no están habilitadas**. El Core de laboratorio puede desplegarse mediante `.github/workflows/argus-deploy.yml`, sujeto a prueba real en Ganimede.

## Separación operacional
- RBAC ARGUS independiente del de OMEGA. Tokens de laboratorio únicamente, no SSO productivo.
- Base SQLite propia; no monta datos/volúmenes de OMEGA.
- No usa socket Docker/Podman ni kubeconfig; no tiene ejecución arbitraria de comandos.
- Las herramientas comunitarias se usarán con imágenes prearmadas verificadas y Jobs de Kubernetes restringidos cuando se apruebe el ejecutor.
- Los cambios ARGUS fusionados en `main` activan su CI/CD propio. Los cambios OMEGA no disparan ARGUS. El despliegue se limita a `argus-system` y requiere validaciones previas.

## Probar localmente
```bash
cd argus
export ARGUS_API_TOKEN='token-local-largo-y-aleatorio'
python3 -m unittest discover -s tests -v
python3 app.py
# En otra terminal:
curl -H "Authorization: Bearer $ARGUS_API_TOKEN" http://127.0.0.1:18082/api/v1/cases
```
El modo local escucha loopback (127.0.0.1). En Kubernetes el Core escucha en el ClusterIP y el acceso desde Ganimede se limita a un port-forward por loopback. No publicar por Internet.

## Casos de uso previstos
1. Control Health: registro y evaluación de controles esperados vs. observados.
2. OpenSCAP: hardening Linux, usando contenido SCAP versionado.
3. Kubescape: evaluación de configuración Kubernetes en clúster autorizado.
4. Docker Bench: configuración del daemon, host y contenedores Docker, exclusivamente en hosts Docker autorizados.
5. Certificados: emisión/renovación mediante acme2certifier y Microsoft AD CS, más inventario y verificación del certificado instalado.

Los casos 2-5 quedan descritos y **deshabilitados**, no se simula haber ejecutado un escaneo ni emitido certificados.

## API inicial
- `GET /healthz`: salud local.
- `GET /api/v1/cases`: catálogo de cinco casos.
- `GET /api/v1/controls`: registros de Control Health.
- `POST /api/v1/controls`: registrar observación con estado y evidencia, requiere token admin de laboratorio.
- `GET /api/v1/audit`: auditoría, requiere token admin.\n- `GET /api/v1/session`: rol de laboratorio.\n- `GET /api/v1/summary`: recuentos basados en observaciones manuales.\n- `GET /api/v1/baselines`: inventario esperado y última observación.\n- `POST /api/v1/baselines`: alta de control esperado para Admin.\n- `PUT /api/v1/baselines/{id}`: activar/desactivar control esperado para Admin.\n- `GET /api/v1/system`: capacidades realmente habilitadas.

Se evita presentar el registro manual de observaciones como monitoreo automatizado.

## Siguientes controles antes de producción
SSO/OIDC de Blue, RBAC por ámbitos (producto/activo/ambiente), API con identidad de servicio, auditoría inmutable, inventario de fuente autoritativa, conectores API read-only, ejecutor con políticas de egress, pruebas end-to-end, almacenamiento robusto y respaldo, HTTPS, rate limiting y verificación de imágenes/digests.
