# ARGUS dentro de OMEGA

**ARGUS es un producto para Blue dentro del repositorio `anicolas1985/omega`, con despliegue GitOps independiente desde `main`.**
No utiliza el repositorio `security-platform`. No cambia los servicios ni los pipelines de OMEGA.

## Estado
MVP de laboratorio con **panel web responsive** y API: resumen, Control Health (observaciones manuales), catálogo de herramientas, vistas informativas de ejecuciones/certificados, administración de estado y auditoría (solo Admin). Incluye persistencia SQLite propia y dos roles de laboratorio. Las herramientas comunitarias y la emisión AD CS **no están habilitadas**. El Core de laboratorio puede desplegarse mediante `.github/workflows/argus-deploy.yml`, sujeto a prueba real en Ganimede.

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

## Panel web
- En el propio Ganimede: abrir `http://127.0.0.1:18082/` con un navegador.
- Desde otro equipo con SSH autorizado: crear un túnel local `ssh -L 18082:127.0.0.1:18082 andy@ganimede` y luego abrir `http://127.0.0.1:18082/`. El nombre del host debe resolver y el túnel requiere acceso SSH ya existente.
- Se solicita token Viewer o Admin de ARGUS. En Ganimede se generaron en `~/.local/share/argus-auth/viewer-token` y `admin-token`, con permisos restringidos. **Nunca incluirlos en tickets, navegador compartido, comandos que persistan en historia ni documentación.**
- El token permanece solo en memoria JavaScript: cerrar o recargar pestaña exige ingresar nuevamente.
- Viewer: lectura de controles y catálogo; Admin: registro manual de observaciones y lectura de auditoría.
- **No es un panel de administración productivo:** no existen SSO/OIDC, gestión de usuarios, conectores activos ni motor de trabajos. La pantalla muestra estos módulos como no disponibles, en lugar de inventar estados o habilitar botones ficticios.
- La interfaz se sirve desde la misma imagen y origen de ARGUS Core; no agrega servicio frontend, CDN ni dependencias JavaScript externas.


## Casos de uso previstos
1. Control Health: registro y evaluación de controles esperados vs. observados.
2. OpenSCAP: hardening Linux, usando contenido SCAP versionado.
3. Kubescape: evaluación de configuración Kubernetes en clúster autorizado.
4. Docker Bench: configuración del daemon, host y contenedores Docker, exclusivamente en hosts Docker autorizados.
5. Certificados: emisión/renovación mediante acme2certifier y Microsoft AD CS, más inventario y verificación del certificado instalado.

Los casos 2-5 quedan descritos y **deshabilitados**, no se simula haber ejecutado un escaneo ni emitido certificados.

## API inicial
- `GET /healthz`: salud local.
- `GET /`: panel web; `GET /ui/app.js` y `GET /ui/styles.css`: recursos estáticos permitidos.
- `GET /api/v1/session`: rol y capacidades efectivas de la sesión (requiere Bearer Token).
- `GET /api/v1/cases`: catálogo de cinco casos.
- `GET /api/v1/controls`: registros de Control Health.
- `POST /api/v1/controls`: registrar observación con estado y evidencia, requiere token admin de laboratorio.
- `GET /api/v1/audit`: auditoría, requiere token admin.

Se evita presentar el registro manual de observaciones como monitoreo automatizado.

## Siguientes controles antes de producción
SSO/OIDC de Blue, RBAC por ámbitos (producto/activo/ambiente), API con identidad de servicio, auditoría inmutable, inventario de fuente autoritativa, conectores API read-only, ejecutor con políticas de egress, pruebas end-to-end, almacenamiento robusto y respaldo, HTTPS, rate limiting y verificación de imágenes/digests.
