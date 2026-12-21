# Perfil NIST CSF 2.0

Para cada función se separa lo que **cubre OMEGA** (software, manifiestos y CI de este repositorio) de lo que es **organizacional** (la entidad que la opera). Estados en el [índice](README.md).

## GV: Gobernar

| Lo que cubre OMEGA | Estado | Evidencia |
| --- | --- | --- |
| Política de reporte de vulnerabilidades | Cubierto | [SECURITY.md](../../SECURITY.md) |
| Decisiones de arquitectura y reglas de seguridad documentadas | Cubierto | `docs/DECISIONES_V2.md`, `AGENTS.md` |
| Mapeo a ASVS, Top 10 y CSF | Cubierto | Esta carpeta |

**Organizacional:** roles y responsabilidades de seguridad, apetito de riesgo, política de contraseñas corporativa, gestión de proveedores, cumplimiento normativo. Pendiente de definir por la organización.

## ID: Identificar

| Lo que cubre OMEGA | Estado | Evidencia |
| --- | --- | --- |
| Inventario de software propio (SBOM CycloneDX del Core) | Cubierto | `.github/workflows/omega-ci-cd.yml` (paso de inventario) |
| Inventario de motores y sus imágenes fijadas | Cubierto | `omega/engine_lock.json`, `omega/extended_lock.json`, `omega/engines.py` |
| Detección de vulnerabilidades en la imagen y en Swagger UI | Parcial (P2) | `.github/workflows/omega-ci-cd.yml` |
| Actualización de acciones e imágenes base | Cubierto | `.github/dependabot.yml` |

**Organizacional:** inventario de activos del clúster, clasificación de datos, evaluación de riesgos, gestión de vulnerabilidades de la plataforma.

## PR: Proteger

| Lo que cubre OMEGA | Estado | Evidencia |
| --- | --- | --- |
| Autenticación, MFA (secreto TOTP cifrado con age) y sesiones | Cubierto | `omega/auth.py`, `omega/totp_secreto.py`, `tests/test_auth_endurecida.py`, `tests/test_totp_cifrado.py` |
| SSO con Entra ID | Cubierto | `omega/oidc.py`, `tests/test_sso.py` |
| Control de acceso por rol y alcance | Cubierto | `omega/api.py`, `tests/test_alcance_lector_api.py` |
| Cabeceras y endurecimiento HTTP | Cubierto | `tests/test_seguridad_servidor.py` |
| Aislamiento de motores, políticas de red y de admisión | Cubierto | `infra/k8s/omega-exec/`, `tests/politica_admision.py` |
| Protección contra SSRF | Cubierto | `omega/destinos.py`, `tests/test_seguridad_servidor.py` |
| Integridad de la cadena de suministro | Parcial (P2, P5) | `ops/omega/verificar_firmas.py`, `.github/workflows/` |
| Respaldo del estado | Cubierto | `omega/respaldo.py`, `.github/workflows/omega-respaldo.yml`, `tests/test_respaldo.py` |

**Organizacional:** capacitación, gestión de identidades corporativas y de ciclo de vida de personas, cifrado de volúmenes, TLS e Ingress, segmentación de red del clúster, gestión de secretos.

## DE: Detectar

| Lo que cubre OMEGA | Estado | Evidencia |
| --- | --- | --- |
| Eventos de seguridad en JSON por stdout y auditoría append-only | Cubierto | `omega/auth.py`, `tests/test_seguridad_servidor.py` |
| Reglas de alerta sugeridas | Parcial (P4) | [alertas-siem.md](alertas-siem.md) |
| Diagnóstico y pruebas de salud | Cubierto | `omega/api.py` (`/salud`), `ops/omega/smoke-diagnostics.py` |

**Organizacional:** recolección y retención de logs, SIEM, guardia 24x7, monitoreo de la infraestructura.

## RS: Responder

| Lo que cubre OMEGA | Estado | Evidencia |
| --- | --- | --- |
| Canal de reporte de vulnerabilidades y plazos objetivo | Cubierto | [SECURITY.md](../../SECURITY.md) |
| Bloqueo temporal de cuentas y de IP, baja de MFA por el administrador | Cubierto | `omega/auth.py`, `tests/test_auth_endurecida.py` |
| Rastro para investigar incidentes | Cubierto | `audit_log`, eventos JSON |

**Organizacional:** plan de respuesta a incidentes, comunicación con partes interesadas, contención en el clúster, notificación regulatoria.

## RC: Recuperar

| Lo que cubre OMEGA | Estado | Evidencia |
| --- | --- | --- |
| Respaldo y restauración verificada del estado | Cubierto | `omega/respaldo.py`, `ops/omega/respaldar-estado.sh`, `tests/test_respaldo.py` |
| Pruebas de resiliencia | Parcial | `.github/workflows/omega-resiliencia.yml`, `ops/omega/prueba-resiliencia.sh`, `tests/test_resiliencia.py` |
| Despliegue reproducible por GitOps | Cubierto | `ops/omega/argocd-corporativo.yaml`, `tests/test_gitops_promotion.py` |

**Organizacional:** objetivos de tiempo y punto de recuperación aprobados, ensayos periódicos de recuperación, comunicación posterior al incidente.
