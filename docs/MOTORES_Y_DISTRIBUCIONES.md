# Distribución y comprobación de motores

La selección funcional, los comandos y las dependencias se resuelven en `omega/engines.py`. Las referencias desplegables de las herramientas adicionales están en `extended_lock.json`. Consultar el detalle del job para identificar la imagen realmente ejecutada en una evaluación histórica.

| Componente | Qué se empaqueta y por qué | Evidencia en GitHub Actions |
|---|---|---|
| Core OMEGA | Python y código propio. La base se fija por digest. | Construcción del Core, HTTP, Chrome, contratos y autorización. |
| cdxgen | Runtime Node, Git y cdxgen fijado. Genera CycloneDX sin instalar dependencias del proyecto. | Contrato offline y validación de la estructura del SBOM. |
| Semgrep | Runtime Python, versión de Semgrep y reglas de OMEGA. Solo Semgrep: sin Opengrep ni envoltorio; los flujos entre archivos los resuelve el motor Opengrep. | Contrato offline y validación del SARIF. |
| Opengrep (flujo de datos entre archivos) | Motor propio, deshabilitado hasta fijar su digest. Binario v2.2.0 verificado con Cosign y fijado por SHA-256, solo las reglas `omega-flujos.yml`. Detalle y secuencia de PRs en [seguridad/opengrep-integracion.md](seguridad/opengrep-integracion.md). | Verificación Cosign, build y flujo Java, C#, JS y Python con el comando del contrato (`omega-opengrep-imagen.yml`). |
| Trivy SCA / archivos | Imagen offline que incorpora las bases general y Java. Los dos modos comparten imagen. | SBOM de prueba con vulnerabilidades conocidas y ejecución de secretos e IaC en la suite del Core. |
| Checkov | Distribución upstream firmada por digest para marcos seleccionados. La receta histórica sigue disponible para solicitudes antiguas que usan el adaptador. | Firma, SBOM, casos positivo y negativo, marcos combinados y validación del adaptador histórico. |
| Grype | Adaptador y caché local de vulnerabilidades. | Contrato y JSON normalizado sobre repositorio de prueba. |
| OSV-Scanner | Adaptador y bases de vulnerabilidades locales. | Contrato y JSON normalizado sobre repositorio de prueba. |
| Bearer | Adaptador y reglas externas locales para código y flujo de datos. | Contrato, JSON y sección de flujo de datos. |
| Presidio | Adaptador de datos sensibles y sus dependencias locales. | Contrato, JSON y marca de truncamiento. |
| Scorecard | Adaptador de prácticas del repositorio. | Contrato, JSON y resultado original de Scorecard. |
| zizmor | Adaptador de reglas de GitHub Actions. | Contrato y JSON normalizado. |
| GuardDog | Adaptador de detección de paquetes sospechosos. | Contrato y JSON normalizado. |
| Gitleaks | Binario oficial fijado por SHA-256, sin red. Aplica a secretos. Los reportes brutos son temporales y se persisten hallazgos sin valores ni contexto. | Contrato y JSON normalizado. |
| TruffleHog | Binario oficial fijado por SHA-256, ejecutado con `--no-verification` y sin red. Aplica a secretos, con la misma regla de persistencia que Gitleaks. | Contrato y JSON normalizado. |
| NuGet (experimental) | `motores/adicionales/nuget.py`, Python puro sin red, y la lista local `nuget_populares.txt`. Aplica a C#. Su digest está en `extended_lock.json`. | `tests/test_nuget.py` sobre `tests/fixtures_nuget`. |

Los workflows publican como artefactos de cada corrida los inventarios CycloneDX de las imágenes de motores y del Core de OMEGA. La imagen nativa e histórica de Checkov tienen inventarios separados.

La matriz se deriva del manifiesto de la versión. Ejecuta imágenes por digest sin red, con usuario sin privilegios y repositorio de sólo lectura. La suite del Core cubre los dos modos de Trivy, que requieren preparación de entrada específica. Un contrato aprobado acredita que el motor corrió y produjo evidencia válida sobre la fixture. La guía distingue esa cobertura de una auditoría de seguridad independiente o una validación exhaustiva de detección.

Para reemplazar una base o un adaptador, abrir un cambio que identifique el publicador y los digests, revise su procedencia y compare las capacidades afectadas sobre la misma fuente. Conservar en la imagen las reglas, bases y dependencias offline que necesite. Para revertir, restaurar el digest y su contrato como un mismo cambio.

## C# y NuGet

- **SAST y flujo de datos (Semgrep).** `motores/semgrep/reglas.yml` incluye reglas `omega-csharp-*` y reglas de taint `omega-csharp-flujo-*`. El taint de Semgrep abierto es intra-función: no cruza métodos ni archivos, así que la cobertura es parcial. El control `dataflow` (grupo «Flujo de datos») cuenta solo para C#, mediante `extended.CHECK_LANGUAGES`. Límites conocidos: `Url.IsLocalUrl` sanea por efecto lateral y puede ocultar rutas mixtas; Dapper se reconoce solo con `using Dapper;`; las vistas `.cshtml` se revisan por expresión regular; CSRF se evalúa en clases `*Controller` sin `[ApiController]`.
- **Paquetes NuGet sospechosos (experimental).** Heurísticas estáticas: fuentes que no son nuget.org o sin TLS, falta de `packageSourceMapping`, versiones flotantes o rangos abiertos, `PackageReference` sin versión (considera Central Package Management), falta de lockfile, typosquatting por distancia de Damerau-Levenshtein contra `nuget_populares.txt`, `Exec` y `Target` que descargan o ejecutan comandos, tareas en línea e `install.ps1`/`init.ps1` vendorizados. No consulta bases de malware. Falsos positivos esperables: fuentes privadas legítimas, `Exec` de compilación (npm, git) y paquetes propios con nombre parecido a uno popular. Rechaza XML con DTD o entidades y acota tamaño y cantidad de archivos.

### Pasos posteriores al merge

1. El merge a `main` dispara `omega-semgrep-imagen.yml`, que publica la imagen de Semgrep con las reglas de C#. Copiar el digest nuevo a `BASE_IMAGES["semgrep"]` en `omega/engines.py` (como en el commit a875772).
2. Publicar la imagen `nuget` con `motores/adicionales/publicar.py ... nuget` (ver [INTEGRACIONES_CONFIGURABLES.md](INTEGRACIONES_CONFIGURABLES.md)). Eso actualiza `omega/extended_lock.json` y habilita el motor. No editar ese archivo a mano.
