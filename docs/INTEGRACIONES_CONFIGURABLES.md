# Activación de las integraciones

## Motores OMEGA

Desde un host Linux con Docker, acceso de lectura a la imagen histórica y escritura en GHCR, preparar una copia de la base de vulnerabilidades de Grype en SNAPSHOTS/grype y las bases de OSV en SNAPSHOTS/osv. Usar como BASE la referencia completa de la imagen histórica de herramientas por digest. FIXTURE debe apuntar a un repositorio de prueba que incluya los lenguajes, manifiestos y workflows aplicables a los motores seleccionados.

    python3 motores/adicionales/publicar.py --base "$BASE" --snapshots "$SNAPSHOTS" --fixture "$FIXTURE" grype osv checkov bearer presidio scorecard zizmor guarddog

Cada candidato debe ejecutar la receta sin red y producir su artefacto antes de publicarse. Incorporar el cambio de omega_v2/extended_lock.json a Git y desplegar la nueva versión del backend para que el selector habilite esos motores.

## Colectores ARGUS

Crear una integración por host y tipo en ARGUS, emitir su clave de colector y guardarla en un archivo de modo 0600 en el host. Ejemplo de configuración TLS:

    {"kind":"tls","host":"app.example.test","port":443,"integration_id":1,"argus_url":"https://argus.example.test","token_file":"/etc/argus/token"}

Ejecutar python3 ops/argus/collect_host.py config.json desde el host de observación. Para Podman usar kind podman en el propio host. Para OpenSCAP usar openscap con profile y datastream locales. La frecuencia depende del programador del host. La captura TLS recoge el certificado que presenta el servidor y permite observar vencimiento y nombre. La confianza de la cadena requiere validación aparte.

El administrador carga el inventario esperado como {"assets":[{"host":"app.example.test","kind":"tls"}]}. Una importación manual no acredita la presencia del colector.

## Trazabilidad

Descargar el contrato desde la evaluación OMEGA. Obtener el ID de una ejecución real de ARGUS para el namespace. Preparar un JSON con context, namespace, pod, container, environment, image_repository, execution, argus_url y token_file. El token debe ser de administrador de ARGUS. Opcionalmente indicar ca_file.

    python3 ops/argus/runtime_trace.py config.json contrato-omega.json

El colector usa kubectl y skopeo para leer el digest y las etiquetas OCI source y revision. ARGUS conserva la evidencia por namespace, el commit esperado y el observado. El contrato de origen lo aporta el operador autenticado. Un ZIP sin commit queda sin evidencia de revisión.

## Entra ID y certificados

ARGUS espera ARGUS_ENTRA_TENANT, ARGUS_ENTRA_SPA_ID, ARGUS_ENTRA_API_ID y ARGUS_ENTRA_REDIRECT. Registrar la SPA y una API v2 con el scope delegado access_as_user y roles Argus.Admin y Argus.Viewer. La red del backend debe permitir consultar las claves públicas en login.microsoftonline.com.

Para el certificado del host, instalar Certbot y preparar un gateway ACME que delegue en la CA. ops/argus/adcs-web-enrollment.cfg.example contiene el ejemplo para AD CS. El JSON del agente incluye host, state_dir absoluto, acme_directory HTTPS, webroot para HTTP-01 y contact. El parámetro ca_file permite confiar en una CA interna.

    python3 ops/argus/certificate_lifecycle.py config.json issue
    python3 ops/argus/certificate_lifecycle.py config.json renew

La renovación respeta el vencimiento que evalúa Certbot. La revocación ACME exige revoke_sha256 y soporte del gateway. Para revocar directamente en AD CS, ops/argus/revoke_adcs.ps1 verifica el RequestId y la huella SHA-256 en la CA configurada. Usar primero -WhatIf con la CA de prueba. Los comandos operan en el host autorizado y las claves privadas permanecen allí.

## Akamai AppSec de lectura

Instalar edgegrid-python y requests en el entorno del colector. Crear una integración akamai por ID de configuración. En el JSON del colector indicar host (el hostname de API de la sección EdgeGrid), profile (el ID como cadena), edgerc (archivo privado 0600), section, integration_id, argus_url y token_file. Conceder lectura a esa configuración. El colector consulta GET /appsec/v1/configs/{id} y reporta si existe una versión activa en producción. La prueba de reglas WAF y la modificación de configuraciones quedan fuera de este control.
