# Política de seguridad

## Cómo reportar una vulnerabilidad

No abras un issue público. Usá el reporte privado de GitHub: pestaña **Security**, opción **Report a vulnerability** de este repositorio. Si no está habilitado, escribile a quien mantiene el repositorio por un canal privado y pedí un contacto seguro antes de enviar detalles.

Incluí: versión o commit, componente afectado, pasos para reproducir, impacto esperado y, si podés, una propuesta de corrección. No incluyas datos reales, secretos ni tokens.

## Qué esperar

| Etapa | Objetivo |
| --- | --- |
| Acuse de recibo | 3 días hábiles |
| Evaluación inicial y severidad | 10 días hábiles |
| Corrección o mitigación de severidad alta o crítica | 30 días corridos, según complejidad |

Son objetivos de trabajo del equipo, no un acuerdo de nivel de servicio. Coordinamos la divulgación con quien reporta y le damos crédito si lo desea.

## Versiones con soporte

Solo la rama `main` y la imagen `omega-v2-backend` que despliega GitOps reciben correcciones.

## Alcance

Dentro del alcance: el Core y el Worker (`omega/`), la interfaz (`omega/web/`), los manifiestos (`infra/`, `ops/`, `docker/`) y los workflows (`.github/`).

Fuera del alcance: `prueba/repo-demo`, que es vulnerable a propósito, y las vulnerabilidades de motores de terceros (Trivy, Semgrep, etc.), que se reportan a sus proyectos.

## Controles y estado

El estado de los controles frente a ASVS 5.0, OWASP Top 10:2025 y NIST CSF 2.0, con evidencia y pendientes, está en [docs/seguridad](docs/seguridad/README.md).
