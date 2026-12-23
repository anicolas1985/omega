# Escaneo de la imagen de contenedor (control `image`)

Decisión de Gaby (19/12/2026): la imagen llega dentro de la fuente como tar de `docker save`. Ni el motor ni
la preparación usan red o el registry.

- **Cómo se pide:** `docker save -o omega-imagen.tar <imagen>` y se incluye `omega-imagen.tar` en el ZIP, en
  cualquier carpeta. El control solo se ofrece cuando la fuente lo trae.
- **Motor:** `trivy-image` usa la misma imagen oficial de Trivy (`ghcr.io/aquasecurity/trivy`, por digest) y la misma base montada en solo lectura
  (`current/trivy`). Comando: `trivy image --input /repo/omega-imagen.tar --scanners vuln --offline-scan ...`.
- **Preparación:** el Job `prepare` extrae solo `omega-imagen.tar` a la raíz de `/repo` (el resto del código no
  se copia) y verifica que sea un tar. Si falta o hay más de uno, falla con un mensaje claro.
- **Almacenamiento:** el PVC de la evaluación es de 1 GiB y guarda el ZIP y la imagen extraída: en la práctica,
  imágenes de hasta ~450 MiB. Trivy usa caché en memoria; `/tmp` sigue con tope de 512 MiB y el pedido por Job
  en 768 MiB (ADR-002).
- **Resultado:** hallazgos con capacidad «Imagen» (paquetes del sistema operativo y de lenguajes en las capas).
- **Admisión:** se agregó `trivy-image` a la lista de transferencias y de PVC. El comando ya pasaba como `trivy`
  de la imagen oficial de Trivy.
