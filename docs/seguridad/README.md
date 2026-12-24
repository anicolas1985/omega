# Seguridad de OMEGA: mapeo a estándares

Esta carpeta describe qué controles de seguridad tiene OMEGA, contra qué estándar se miden y qué evidencia (archivo y prueba) los respalda. Es una autoevaluación del equipo. No es una certificación ni una auditoría independiente.

| Documento | Contenido |
| --- | --- |
| [asvs-l2.md](asvs-l2.md) | OWASP ASVS 5.0, nivel 2, por capítulo, con estado y evidencia |
| [asvs-l2-brechas.md](asvs-l2-brechas.md) y [asvs-l2-requisitos.csv](asvs-l2-requisitos.csv) | Relevamiento requisito por requisito de ASVS 5.0 L1/L2 y brechas abiertas |
| [totp-cifrado.md](totp-cifrado.md) | Cifrado del secreto TOTP con age: formato, modos de falla, recuperación, respaldo y rotación |
| [inventario-datos-api.md](inventario-datos-api.md) | Datos que entran y salen de cada endpoint de la API, con su clasificación. Generado: lo regenera `publicar` en desa |
| [inventario-datos-bd.md](inventario-datos-bd.md) | Tablas y columnas de la base SQLite con su clasificación, retención, respaldo y protección en reposo, y hallazgos de datos sensibles en claro. Se regenera con `python3 -m omega.inventario_bd` |
| [criptografia-omega.md](criptografia-omega.md) | Inventario criptográfico de OMEGA: algoritmos, claves y certificados |
| [owasp-top-10-2025.md](owasp-top-10-2025.md) | OWASP Top 10:2025, A01 a A10 |
| [nist-csf-2.0.md](nist-csf-2.0.md) | Perfil NIST CSF 2.0 (GV, ID, PR, DE, RS, RC), separando lo que cubre OMEGA de lo organizacional |
| [alertas-siem.md](alertas-siem.md) | Eventos de seguridad en JSON y reglas de alerta sugeridas |
| [reglas-logica-negocio.md](reglas-logica-negocio.md) | Reglas heurísticas de Semgrep para lógica de negocio (Spring, ASP.NET Core, Express y NestJS) |
| [perfil-organizacion.md](perfil-organizacion.md) | Perfil `reglas_org.yml` con envoltorios, fuentes y sanitizadores propios, y modo de taint ruidoso |
| [opengrep-integracion.md](opengrep-integracion.md) | Opengrep como motor propio en paralelo con Semgrep, flujos entre archivos y secuencia de merge |
| [sonarqube-curls.md](sonarqube-curls.md) | Comandos curl y variables para juntar la evidencia de SonarQube del checklist de ciberseguridad v4.5, y lectura por control |

La política de reporte de vulnerabilidades está en [SECURITY.md](../../SECURITY.md).

## Convenciones de estado

| Estado | Significado |
| --- | --- |
| Cubierto | Hay control en el código o la configuración y una prueba o validación automática que lo ejercita. |
| Parcial | El control existe, pero con un límite documentado o sin prueba automática completa. |
| Pendiente | No está implementado o depende de una decisión que todavía no se tomó. |
| Organizacional | Lo debe resolver la organización que opera OMEGA, no el software. |

## Plazos de actualización de componentes propios

Para los componentes de terceros de OMEGA (imágenes de motores, imagen base, Swagger UI vendorizado y acciones de CI), una vulnerabilidad publicada se corrige o se mitiga en: crítica 7 días, alta 30, media 90 y baja 180. Si está en el catálogo KEV de CISA, 2 días. Sin vulnerabilidades, se actualizan al menos una vez por trimestre. Son valores iniciales (ASVS 5.0 V15.1.1): los fija el comité de seguridad.

## Pendientes consolidados

- **P1 (cerrado con límite).** El secreto TOTP se guarda cifrado con `age` y la identidad de la bóveda ([totp-cifrado.md](totp-cifrado.md)). Sigue en claro donde no se monta la identidad (Docker local); el Core avisa al arrancar. Falta una política de gestión de claves con su ciclo de vida (V11.1.1).
- **P2.** El escaneo de la imagen y de Swagger UI en CI informa y publica el reporte, pero no bloquea el merge por severidad. Definir el umbral con el equipo.
- **P3.** `docker/compose.yaml` no filtra el egreso del Core por destino (solo hay validación anti-SSRF en la aplicación). En Kubernetes lo cubren las políticas de red.
- **P4.** No hay envío automático de los eventos a un SIEM. OMEGA los emite por stdout y el recolector del clúster debe reenviarlos. Las reglas de [alertas-siem.md](alertas-siem.md) son sugerencias sin desplegar.
- **P5.** No hay un `pip` ni un `npm` del producto que Dependabot pueda vigilar. El Swagger UI vendorizado (`omega/web/vendor/swagger-ui`) se actualiza a mano.
- **P6.** `motores/trivy/Dockerfile.offline` no lo detecta Dependabot por su nombre de archivo. Se actualiza con el workflow `omega-bases.yml`.
- **P7.** Faltan pruebas de penetración externas y una revisión formal de ASVS por terceros.
- **P8.** Las dependencias de los motores de terceros se controlan por digest y firma (`ops/omega/verificar_firmas.py`), pero la revisión de sus avisos de seguridad es manual.
- **P9.** Brechas de ASVS 5.0 L1/L2 requisito por requisito: ver [asvs-l2-brechas.md](asvs-l2-brechas.md).
