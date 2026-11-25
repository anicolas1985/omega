# Distribución y comprobación de motores

La selección funcional, los comandos y las dependencias se resuelven en `omega_v2/engines.py`. Las referencias desplegables de las herramientas adicionales están en `extended_lock.json`. Consultar el detalle del job para identificar la imagen realmente ejecutada en una evaluación histórica.

| Componente | Qué se empaqueta y por qué | Evidencia en GitHub Actions |
|---|---|---|
| Core OMEGA | Python y código propio. La base se fija por digest. | Construcción del Core, HTTP, Chrome, contratos y autorización. |
| Core ARGUS | Aplicación, interfaz, OpenSSL, Kubescape y reglas. Base Python por digest y descargas de Kubescape con checksum. | Construcción, pruebas de permisos, persistencia y análisis offline de un manifiesto sintético. |
| cdxgen | Runtime Node, Git y cdxgen fijado. Genera CycloneDX sin instalar dependencias del proyecto. | Contrato offline y validación de la estructura del SBOM. |
| Semgrep | Runtime Python, versión de Semgrep y reglas de OMEGA. | Contrato offline y validación del SARIF. |
| Trivy SCA / archivos | Imagen offline que incorpora las bases general y Java. Los dos modos comparten imagen. | SBOM de prueba con vulnerabilidades conocidas y ejecución de secretos e IaC en la suite del Core. |
| Checkov | Distribución upstream firmada por digest para marcos seleccionados. La receta histórica sigue disponible para solicitudes antiguas que usan el adaptador. | Firma, SBOM, casos positivo y negativo, marcos combinados y validación del adaptador histórico. |
| Grype | Adaptador y caché local de vulnerabilidades. | Contrato y JSON normalizado sobre repositorio de prueba. |
| OSV-Scanner | Adaptador y bases de vulnerabilidades locales. | Contrato y JSON normalizado sobre repositorio de prueba. |
| Bearer | Adaptador y reglas externas locales para código y flujo de datos. | Contrato, JSON y sección de flujo de datos. |
| Presidio | Adaptador de datos sensibles y sus dependencias locales. | Contrato, JSON y marca de truncamiento. |
| Scorecard | Adaptador de prácticas del repositorio. | Contrato, JSON y resultado original de Scorecard. |
| zizmor | Adaptador de reglas de GitHub Actions. | Contrato y JSON normalizado. |
| GuardDog | Adaptador de detección de paquetes sospechosos. | Contrato y JSON normalizado. |

Los workflows publican como artefactos de cada corrida los inventarios CycloneDX de las imágenes de motores y de ambos Cores. El inventario de ARGUS incluye Kubescape y las dependencias empaquetadas en ese Core. La imagen nativa e histórica de Checkov tienen inventarios separados.

La matriz se deriva del manifiesto de la versión. Ejecuta imágenes por digest sin red, con usuario sin privilegios y repositorio de sólo lectura. La suite del Core cubre los dos modos de Trivy, que requieren preparación de entrada específica. Un contrato aprobado acredita que el motor corrió y produjo evidencia válida sobre la fixture. La guía distingue esa cobertura de una auditoría de seguridad independiente o una validación exhaustiva de detección.

Para reemplazar una base o un adaptador, abrir un cambio que identifique el publicador y los digests, revise su procedencia y compare las capacidades afectadas sobre la misma fuente. Conservar en la imagen las reglas, bases y dependencias offline que necesite. Para revertir, restaurar el digest y su contrato como un mismo cambio.
