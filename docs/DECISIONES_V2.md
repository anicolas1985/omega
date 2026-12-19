# OMEGA v2 - Arquitectura, decisiones y backlog

> **Documento histórico.** Registra el alcance y las decisiones de la PoC (noviembre de 2026). Ya se implementaron el acceso por Ingress, los fetchers de GitHub y GitLab, el catálogo completo de motores, SSO con Entra ID y las bases offline. El estado vigente está en el [README](../README.md) y en [arquitectura objetivo](ARQUITECTURA_OBJETIVO.md).

## Alcance de la PoC
- Plataforma: clúster Kubernetes con Cilium y Argo CD, independiente del proveedor.
- Acceso solo local por port-forward loopback; **sin exposición pública** hasta implementar identidad y TLS.
- `omega-system`: Core HTTP y Worker, mismo backend Python con comandos distintos. Un PVC local de estado.
- `omega-exec`: scanners por Jobs, egress/ingress denegados, sin ServiceAccount token ni credenciales, workspace PVC exclusivo por motor y evaluación. Pods de transferencia confiables preparan y recuperan artefactos.
- `omega-bases`: namespace reservado para actualización de fuentes de inteligencia, hoy sin runtime.
- Prioridad seleccionada por el usuario: crítica, alta, normal, baja. Kubernetes planifica según `requests`; la PoC limita el número de evaluaciones activas por seguridad. No existe todavía un planificador completamente dinámico.
- Retención configurable desde UX: **decisión de producto pendiente de implementación**.
- Arquitectura visual manual por repositorio (nodos/relaciones, SHA-256, revisiones append-only): implementada como declaración no aprobada, sin reconciliación automática ni validación SAE.
- Código fuente por ZIP o fixture sintético. Fetcher GitHub/GitLab/Git interno y fuentes autorizadas: **backlog**.
- Integrados al recorrido E2E: cdxgen, Semgrep, Trivy SCA (depende del SBOM) y Trivy fs (secretos e IaC). Contrato único en `omega/engines.py` y DAG genérico en el Worker. Pendientes: Grype, OSV, Checkov, Bearer y Bearer Dataflow, Presidio, Scorecard, zizmor y GuardDog.

## Reglas de seguridad
1. Los motores no tienen red, acceso a Kubernetes, secretos, ni almacenamiento de otras evaluaciones.
2. Las transferencias son Jobs separados con acceso limitado al Core y DNS.
3. No inferir cobertura ni ausencia de riesgo a partir de un escaneo parcial.
4. No borrar `omega-datos` ni el respaldo local validado.
5. No exponer la PoC por Ingress/Internet sin autenticación implementada y validada.
6. Matriz de políticas Cilium visible en UX, solo lectura, exclusivamente sobre namespaces OMEGA: **backlog de interfaz**. Mantener GitOps como fuente de cambios.
7. Retirar el legacy solo después de backup y E2E, manteniendo un punto de recuperación en Git.

## Backlog ordenado
- P0: estabilizar E2E, timeouts/cancelación, limpieza de PVC y reconciliación tras reinicio, tests de aislamiento real Cilium y autorización de Jobs en admisión.
- P1: Trivy SCA y bases `omega-bases` offline; Grype, OSV y resto del catálogo; conectores Git/ZIP con Fetcher restringido; persistencia y reportes normalizados; DefectDojo.
- Identidad local con roles, sesiones y auditoría append-only; circuito editorial con cuatro ojos y versiones inmutables (ver `IDENTIDAD_Y_APROBACIONES.md`): **implementado**.
- P1 para publicación pública: autenticación OIDC/SSO (reemplaza la identidad local), HTTPS Let's Encrypt/cert-manager administrados por nombre y dominio. DNS explícitamente fuera del alcance actual.
- P2: UX de retención configurable, matriz de comunicaciones aplicada/validada, actualización de bases «ahora», logging y auditoría.
- Backlog posterior a PoC: almacenamiento compatible con S3, namespace temporal por evaluación, HA y mejoras visuales.

## Recuperación
- Código anterior en la referencia histórica `archive/omega-legacy-pre-v2-20261122`, commit `1e3fad42eac18fc81dce117ae7c7573f47790040`.
- Datos: el PVC `omega-datos` y el namespace `omega-poc` se borraron el 27/11/2026 por decisión del responsable; ya no hay datos del PoC. Los respaldos privados de OMEGA v2 quedan en `~/.local/share/omega-backups/` del host, con SHA-256.
- El historial Git sigue accesible. Los registros/artefactos y releases de GitHub no se borran automáticamente.

Este documento refleja decisiones del proyecto OMEGA, no políticas ni aprobaciones institucionales del Banco.
