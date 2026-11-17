# PII en Omega: implementación y límites

## Estado en la rama de integración

El carril **`presidio-pii`** forma parte del grupo `datos` del escaneo normal, junto a Semgrep-datos. Usa `presidio-analyzer==2.2.366` y spaCy con modelo inglés instalado en la **imagen**, sin requerir servicios PII externos en ejecución. La biblioteca `tldextract==5.4.0` se configura expresamente con una lista de URLs vacía para impedir el intento de descargar la Public Suffix List; utiliza el snapshot incorporado y puede no conocer TLD recién incorporados. La CI principal `Imagen` valida los tests y ejecuta Presidio real con red deshabilitada. Se elimina el workflow independiente `Pruebas de PII (PR)`.

**PII no equivale a vulnerabilidad ni fuga.** Los hallazgos se etiquetan `datos`, severidad `info`, prioridad correspondiente a la política actual de Omega. Forman parte de los informes, matrices y artefactos DefectDojo como información de revisión. La existencia de valores en código requiere análisis humano, no constituye incumplimiento confirmado.

## Cobertura de Presidio

- CUIT/CUIL: patrón y dígito verificador.
- CBU: patrón y dos dígitos verificadores.
- DNI: patrón numérico solo con palabras de contexto.
- Correo electrónico, teléfono, tarjeta: reconocedores del modelo y biblioteca base.
- Archivos de texto seleccionados; se omiten enlaces, dependencias y formatos binarios.
- No cubre CVU, PDFs, imágenes ni NER completo en español; pueden existir falsos negativos y positivos.

Se aplican límites de bytes por archivo, volumen total y resultados. Si se omiten archivos o se truncan resultados, el carril queda `parcial` y la cobertura general es incompleta. No debe reportarse como inspección completa de todos los archivos.

## Confidencialidad

El carril guarda solamente entidad, ruta relativa, línea y score. No incluye valores de PII, posiciones de texto o muestras en su JSON. Los informes construidos a partir de estos hallazgos tampoco muestran los valores; las líneas coincidentes se reemplazan por un marcador completo en el artefacto `fragmentos.json` incluso si otro detector genera hallazgos cercanos.

Límites de la garantía: otros escáneres pueden generar salidas crudas con fragmentos sensibles y los repositorios originales pueden contener valores. La no exposición en la salida del carril Presidio no sustituye el control integral de datos en el resto de las herramientas y reportes.

## Privado OSS

**Experimental y deshabilitado por defecto.** Se ofrece `scripts/privado_oss.sh` para ejecutar explícitamente en el host, fuera del contenedor principal, sobre una copia temporal. Requiere una verificación previa de egreso, compatibilidad Docker/Podman, parámetros de `privado scan` y estructura real del resultado. Solo tras esa evaluación puede habilitarse con `OMEGA_PRIVADO_HABILITADO=1`.

No se da socket Docker a Omega. `--skip-upload` no garantiza ausencia de telemetría; el script no participa del escaneo normal, no modifica las matrices de Omega y no envía resultados a DefectDojo.

## Criterios de release

La integración entra por el PR de PII y debe pasar las pruebas unitarias, compilación, verificación de herramientas, análisis real sin red de PII sintética, escaneo funcional completo y prueba de servicio de `Imagen`. La integración a `main` no equivale a desplegar la nueva imagen. La publicación se habilita exclusivamente mediante el flujo de versionado/release de Omega.
