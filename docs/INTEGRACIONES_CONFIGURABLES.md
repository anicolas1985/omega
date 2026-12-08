# Activación de las integraciones

## Motores OMEGA

Desde un host Linux con Docker, acceso de lectura a la imagen histórica y escritura en GHCR, preparar una copia de la base de vulnerabilidades de Grype en SNAPSHOTS/grype y las bases de OSV en SNAPSHOTS/osv. Usar como BASE la referencia completa de la imagen histórica de herramientas por digest. FIXTURE debe apuntar a un repositorio de prueba que incluya los lenguajes, manifiestos y workflows aplicables a los motores seleccionados.

    python3 motores/adicionales/publicar.py --base "$BASE" --snapshots "$SNAPSHOTS" --fixture "$FIXTURE" grype osv checkov bearer presidio scorecard zizmor guarddog

Cada candidato debe ejecutar la receta sin red y producir su artefacto antes de publicarse. Incorporar el cambio de omega/extended_lock.json a Git y desplegar la nueva versión del backend para que el selector habilite esos motores.
