# OMEGA v2 · PoC Kubernetes

OMEGA analiza repositorios de software mediante motores aislados. El objetivo de esta versión es demostrar el flujo **crear evaluación → preparar código → ejecutar motores sin red → recuperar evidencia → consultar resultados**.

**Estado: PoC, sin equivalencia funcional con la versión 1.5.6.** La UX v2 incluye catálogo manual de cuatro niveles, editor visual de arquitectura con revisiones no aprobadas, vínculo contextual por evaluación, hallazgos normalizados (deduplicación exacta) e informes de trabajo Ejecutivo/Técnico/Remediación en HTML y JSON. Ninguno sustituye una revisión o publicación SAE. Motores en ejecución, todos sin red y desde imágenes fijadas por digest: cdxgen (SBOM), Semgrep (SAST), Trivy SCA (sobre el SBOM de cdxgen) y Trivy fs (secretos e IaC con checks embebidos). El contrato de cada motor (comando, salida, capacidades y dependencias) vive en `omega_v2/engines.py`, y el Worker lo ejecuta como un DAG. Las capacidades sin motor (datos sensibles y flujo de datos) se informan como «sin cobertura» en el tablero y en los informes. Los informes del motor v1 y la integración DefectDojo aún no están conectados a esta UX.

## Diseño

- `omega-system`: Core y Worker como Deployments separados. Un único PVC local `omega-v2-state` almacena evaluaciones, fuentes y resultados.
- `omega-exec`: para cada motor se crea un PVC independiente y tres Jobs: preparador confiable, scanner offline y recolector confiable. Los Pods scanner no reciben Secret ni token Kubernetes y quedan bajo `NetworkPolicy` deny-all.
- `omega-bases`: namespace separado y cerrado, pendiente de implementar el actualizador automático.
- Cilium restringe la comunicación del Worker a Kubernetes y de los Jobs confiables al Core.
- `local-path` mantiene el estado solamente en Ganimede. No hay HA ni almacenamiento de objetos.
- El usuario selecciona prioridad crítica, alta, normal o baja. Kubernetes admite los Pods según sus requests; el Worker mantiene un límite de seguridad de hasta cuatro orquestaciones simultáneas.
- Cancelación cooperativa, con separación de estado entre solicitud y confirmación. Se conservan resultados ya recibidos.

## Identidad y aprobación de informes

Todo dato y toda acción requieren sesión. Hay cuatro roles (lector, analista, revisor SAE y admin) y auditoría de solo agregado. Los informes siguen el circuito borrador → revisión → aprobación → publicación, con control de cuatro ojos, versiones inmutables con huella SHA-256 y salida en HTML y PDF. Detalle y recuperación de acceso: `docs/IDENTIDAD_Y_APROBACIONES.md`.

## Acceso inicial

| Interfaz en Ganimede | URL |
| --- | --- |
| Argo CD | https://127.0.0.1:8081/ |
| OMEGA | http://127.0.0.1:8082/v2 |
| ARGUS | http://127.0.0.1:8083/ |

Desde otro equipo con acceso SSH a Ganimede:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 8081:127.0.0.1:8081 -L 8082:127.0.0.1:8082 -L 8083:127.0.0.1:8083 andy@ganimede
```

`http://127.0.0.1:8082/v2` **únicamente en el host Ganimede** después de desplegarse satisfactoriamente. El servicio es accesible por `kubectl port-forward` en loopback, sin Ingress ni puertos públicos. **Hay identidad local con roles, pero sin TLS ni SSO: está prohibido publicarla en la LAN o en Internet.** La contraseña inicial de `admin` queda en `~/.local/share/omega-auth/admin-password` de Ganimede.

Admite evaluar el repositorio sintético de demostración o subir un ZIP (máximo 20 MiB comprimidos, 100 MiB descomprimidos). No clona todavía repositorios privados ni usa credenciales Git. Los motores no tienen red ni acceso a credenciales.

## CI/CD y recuperación

El único workflow `.github/workflows/omega-v2-cleanbreak.yml` prueba el backend, publica una imagen fijada por digest, actualiza GitOps y utiliza el runner de Ganimede para sincronizar las tres Applications de Argo CD, ejecutar el smoke E2E y mantener el acceso local. Las siguientes versiones **no dependen del runtime legacy**.

Durante el corte inicial se realizó un respaldo verificado del PVC histórico `omega-datos`, que se conserva para recuperación y no se elimina mediante GitOps.

Punto de recuperación del código anterior: rama `archive/omega-legacy-pre-v2-20261122` (commit `1e3fad42eac18fc81dce117ae7c7573f47790040`). Los backups se guardan en `~/.local/share/omega-backups` de Ganimede, con permisos privados y hash SHA-256.

## Actualización de bases independiente

El workflow `.github/workflows/omega-v2-bases.yml` refresca la imagen Trivy offline con DB y Java DB, fija en `omega_v2/engine_lock.json` el digest publicado y dispara el deploy de OMEGA. Se ejecuta por separado, nunca durante una evaluación; puede lanzarse manualmente desde Actions o dispararse mediante el archivo `ops/v2/base-update-request.txt`. La UX administrativa enlaza a ese workflow; el Core local sin autenticación no tiene un token de escritura para GitHub.

## Límites pendientes

Actualización independiente de bases, Grype, OSV, Checkov, Bearer, Presidio y herramientas restantes, SSO y publicación HTTPS/Let's Encrypt, controles de admisión de Jobs, histórico de hallazgos equivalente a v1, diagnóstico más profundo de cancelaciones y políticas de retención editables. No atribuir a esta PoC capacidades que aún no tiene.
