# OMEGA v2 · Bases y motores offline

**Principio:** ninguna evaluación descarga CVE, firmas, reglas ni ejecutables desde Internet. El motor SCA debe usar una imagen que incluye un snapshot verificable de las bases de Trivy.

## Origen y actualización

La imagen base es el artefacto oficial `ghcr.io/aquasecurity/trivy`. Se resuelve a un digest inmutable en CI; la fuente y el digest resultante se guardan en `omega_v2/engine_lock.json`. Para esta PoC se parte de Trivy 0.76.2. Antes de actualizar versiones de proveedor hay que revisar seguridad de la cadena de suministro; fijar un digest no es garantía de procedencia.

El workflow `omega-bases.yml` es **independiente** del pipeline normal de OMEGA. Se ejecuta por programación, manualmente desde GitHub Actions o por cambio de `ops/omega/base-update-request.txt`. Baja DB y Java DB durante el build y publica una imagen con ambas bases. Luego cambia el lock, disparando el build/deploy normal únicamente por ese cambio.

## Contrato de ejecución

Cuando existe una imagen Trivy con digest válido:
1. cdxgen produce un SBOM CycloneDX.
2. Un Job confiable recupera ese SBOM del Core y lo prepara en un PVC exclusivo de Trivy.
3. El scanner lee las bases directamente desde `/opt/trivy-cache` dentro de su propia imagen, con el sistema de archivos en solo lectura. No hay initContainer ni copia: Trivy 0.76.2 abre `trivy.db` con bbolt en modo `ReadOnly` y la base Java es SQLite, que se abre en lectura. El caché de artefactos usa `--cache-backend memory`.
4. Trivy analiza el SBOM con `--offline-scan`, `--skip-db-update`, `--skip-java-db-update` y `--skip-version-check`, sin red.

Antes de fusionar cualquier cambio, el job `probar` baja la imagen fijada en el lock y la ejecuta con los mismos argumentos que genera `omega_v2/kube.py`, con `--network none` y `--read-only`. La prueba exige vulnerabilidades sobre un SBOM sintético (lodash 4.17.20), para comprobar que la base se leyó de verdad. El workflow de bases hace la misma prueba antes de publicar una imagen nueva.

Motivo del cambio (22/11/2026): el snapshot pesa ~3,2 GB y se copiaba en cada escaneo a un `emptyDir` limitado a 1 GiB. Eso tardaba ~2,5 minutos y dejaba el Pod expuesto a desalojo por exceder el límite.
5. Un recolector confiable entrega JSON al Core.
6. Si falta SBOM, el motor queda **blocked**. No se declara SCA cubierto por tener una imagen instalada.

Los scanners no reciben credenciales, tokens ni conectividad. El download de bases sucede únicamente durante el build del workflow separado.

## Limitaciones

- El snapshot no incluye necesariamente todas las fuentes o ecosistemas de amenazas. La ausencia de hallazgos no prueba seguridad.
- La actualización nativa desde la UX no está habilitada: el Core PoC no autentica usuarios ni debe conservar un token con permisos de escritura a GitHub. La UX dirige a la ejecución manual controlada en Actions.
- La primera activación debe pasar un smoke real con Trivy y tres artefactos; hasta entonces el lock se mantiene sin imagen.
- Fuentes externas de inteligencia distintas a Trivy, licencias y cumplimiento de versiones quedan pendientes.
