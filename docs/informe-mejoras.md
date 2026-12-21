# Análisis de mejoras del informe de OMEGA

Estado evaluado: rama `informe-mejoras` (desde `origin/desa`), línea de base de 1289 pruebas en verde. Este documento
es la etapa 1. La etapa 2 implementa las mejoras elegidas en la sección "Qué se implementa".

## Cómo se evaluó

- Se levantó un Core real con datos temporales, sembrados con el mismo `prepare` de `tests/ui_e2e.py` (dos hallazgos,
  evaluación parcial con dos motores) y una evaluación sintética con 5000 hallazgos.
- Se pidieron los tres informes (`ejecutivo`, `tecnico`, `remediacion`) en `html`, `pdf` y `json`, más el portable
  v3 (`?format=v3`) por `GET /api/evaluations/{eid}/reports/{tipo}`.
- Se sacaron capturas con Chromium a 1280 px, a 390 px y con `emulate_media(media="print")`, y se extrajo el texto
  de cada PDF leyendo sus streams.
- Script, HTML, PDF, JSON y capturas viven fuera del repo, en `/projects/sandbox/informe-analisis/` (`generar.py`,
  `capturas.py`, `pdftexto.py`, `medidas.json`, `dom.json`). Las capturas no se versionan.

Límite de la muestra: el sembrado no registra ejecuciones de motores, por eso la tabla "Herramientas y versiones" dice
"sin ejecución registrada" en todas las filas. Eso es un efecto del sembrado, no del informe. Tampoco hay evaluación
anterior, así que la tendencia no se pudo ver con datos.

## Hallazgos con evidencia

### Ejecutivo

- La decisión está arriba: el título "Veredicto: Evaluación incompleta" y la línea "Decisión que se pide" aparecen
  antes de cualquier detalle (`ejecutivo-escritorio.png`). Esto está bien.
- La tabla de severidad no dice qué cuenta: tiene un encabezado `alta` y una celda `2`, sin rótulo de fila ni de
  total (`ejecutivo-escritorio.png`). Hay que rotularla ("Hallazgos por severidad").
- "Plazos de remediación" es una sola línea de texto ("En plazo: 2"). El JSON ya trae `plazos` con vencido, por
  vencer, en plazo, resuelto y exceptuado, y `previous_evaluation` con `new_findings`, pero el informe no muestra
  tendencia ni resalta lo vencido (`chico-ejecutivo.json`).
- Ocupa dos tercios de la página con la tabla de 19 motores. Para un lector ejecutivo es ruido: lo relevante es
  "2 de 19 motores con evidencia", que ya está en la línea de cobertura.
- Las limitaciones repiten nueve veces "Capacidad sin cobertura en esta evaluación: X" en filas separadas.

### Técnico

- Tiene índice con anclas, buscador, filtros de prioridad, severidad y motor, y paginación
  (`tecnico-escritorio.png`). Es la mejor pieza del conjunto.
- Cada hallazgo muestra título, severidad, motor, ubicación y regla. En la muestra no hay descripción ni
  reproducción; el campo `description` del JSON viene vacío. No hay forma de ver evidencia sin salir al JSON.
- El HTML clásico no tiene `main` ni salto de contenido (`dom.json`: `main: 0`), aunque sí `nav` y ancla.
- Los `th` no llevan `scope` (26 `th`, 0 con `scope`), igual que en los otros dos informes.

### Remediación

- Agrupa por causa y muestra plazo sugerido y vencimiento (`remediacion-escritorio.png`). Responsable siempre dice
  "Sin asignar" y no hay columna de esfuerzo.
- Las acciones son genéricas: "Ajustar la configuración del recurso para que cumpla el control: S3 público..." para
  una regla de Trivy con identificador `AVD-AWS-0086`. Sirve poco como guía; `remediation` y `references` vienen
  vacíos en el JSON para estas reglas.
- A 1280 px la columna "Severidad" se parte en "Severi / dad". En móvil las tablas se comprimen hasta partir
  palabras letra por letra (`remediacion-movil.png`: "Halla zgo", "Ubi cac ión", "sin ejecuc ión registr ada").
  Alto de página en móvil: 5397 px contra 2488 px en escritorio.

### Portable v3

- Diseño más cuidado: veredicto grande, tres indicadores, "Qué hacer ahora" con enlaces a evidencia, secciones
  plegables, inventario con filtros (`portable-v3-escritorio.png`). Un solo archivo, sin recursos externos.
- Tiene `main`, `nav`, `lang="es"` y 17 SVG, todos con `aria-label` o título (`dom.json`: `svgSinTitulo: 0`).
- El pie de metadatos dice "Sin commit ni huella de la fuente en los metadatos del informe": para un auditor es
  una carencia visible. La lista "Qué cubrió la evaluación" mezcla limitaciones con cobertura, y las diez filas
  "Capacidad sin cobertura" repiten el mismo texto.
- Paleta y términos difieren de los informes clásicos (otros rótulos: "Observaciones técnicas" contra
  "Hallazgos únicos"). Se anota; no se unifica en esta ronda.

### PDF

Texto extraído con `pdftexto.py`; `omega/pdf.py` tiene 78 líneas y solo dibuja texto.

- No hay portada, índice ni tablas: lo que en HTML es tabla sale como líneas de texto con separador `·`
  (`chico-remediacion.pdf`).
- Los títulos no se mantienen con su contenido: el técnico termina en una página 3 con una sola línea de texto
  ("hallazgo se gestiona en DefectDojo."), huérfana.
- "Herramientas y versiones" ocupa la mayor parte de las páginas del ejecutivo y del técnico, con dos líneas por motor.
- No hay imágenes ni gráficos. Las capturas de pruebas curl no llegan al PDF.
- Con la muestra chica el técnico sale en 3 páginas y no muestra descripción de los hallazgos.

### Auditoría y trazabilidad

- El JSON ya trae `artifacts` con motor, `sha256` y fecha, `tools`, `intelligence` y `limitations`. El HTML y el PDF
  no muestran las huellas de los artefactos, solo el estado de cada motor.
- Las versiones guardadas (`omega/informes_guardados.py`) tienen `sha256` del contenido y triggers que impiden
  modificarlas. Cualquier cambio de renderizado solo toca informes nuevos, y se prueba explícitamente.
- Faltan en el informe: commit y huella de la fuente (el portable lo admite), excepciones aprobadas listadas y
  límites de lo evaluado en un solo bloque.

### Accesibilidad e impresión

- Contraste: no se midió con herramienta. A ojo, el texto sobre fondo claro es legible; el gris secundario del portable
  conviene revisarlo en la etapa 2 con cálculo.
- `lang="es-AR"` en los clásicos y `es` en el portable. Un solo `h1` en todos y jerarquía `h1/h2/h3` sin saltos.
- Solo `prefers-reduced-motion` en `vistas.py` (clase `.girando`). `@media print` hay en `report.css` y en
  `informe_completo.py`; las capturas de impresión (`*-impresion.png`) se ven iguales a pantalla salvo el portable,
  que no se comprime.
- Sin desborde horizontal a 390 px (`scrollW` igual a `clientW` en todos), pero a costa de partir palabras (ver arriba).
- Teclado: el técnico y el portable tienen filtros nativos (`input`, `select`) y enlaces; no se probó orden de
  tabulación completo.

### Rendimiento con 5000 hallazgos

Tiempos de respuesta del Core (una corrida, máquina de desarrollo, incluye render) y tamaño de lo recibido:

| Informe | Formato | Tiempo (s) | Tamaño |
|---|---|---|---|
| Ejecutivo | HTML | 0,124 | 6,9 KB |
| Ejecutivo | PDF | 0,112 | 7,9 KB (2 páginas) |
| Técnico | HTML | 0,179 | 1,03 MB |
| Técnico | PDF | 0,253 | 726 KB (178 páginas) |
| Técnico | JSON | 0,187 | 2,88 MB |
| Remediación | HTML | 0,184 | 2,47 MB |
| Remediación | PDF | 0,399 | 1,88 MB (252 páginas) |
| Remediación | JSON | 0,152 | 2,43 MB |
| Portable v3 | HTML | 0,637 | 2,89 MB |

Con la muestra chica el portable pesa 85 KB y responde en 0,034 s. El rendimiento no es un problema hoy: el costo
está en el tamaño del portable y en la cantidad de páginas del PDF, no en el tiempo. Lo que sí molesta con 5000
hallazgos es que el PDF de remediación tiene 252 páginas sin índice ni resumen al principio. El ejecutivo sigue
midiendo lo mismo, lo cual es correcto.

## Lista priorizada

Valor para quien lee contra esfuerzo y riesgo de cambiar. Riesgo cuenta compatibilidad (JSON, versiones guardadas,
CSP). Ninguna de las elegidas cambia el esquema del JSON; si hiciera falta un campo, sería aditivo.

| # | Mejora | Valor | Esfuerzo | Riesgo | Decisión |
|---|---|---|---|---|---|
| 1 | PDF legible: portada con resumen, numeración, títulos que no quedan al final de página, tablas simples para hallazgos y acciones, sin dejar páginas huérfanas (`omega/pdf.py`, `omega/reporting.py`) | Alto | Medio | Bajo (solo informes nuevos) | Se implementa |
| 2 | Ejecutivo: rotular la tabla de severidad, mostrar tendencia contra la evaluación anterior y plazos vencidos destacados, y plegar la tabla de herramientas (`omega/reporting.py`, `omega/plazos.py`) | Alto | Bajo | Bajo (datos ya en el JSON) | Se implementa |
| 3 | Tablas legibles en móvil e impresión: sin partir palabras, columna "Severidad" con ancho mínimo, desplazamiento horizontal contenido (`omega/report.css`) | Medio | Bajo | Bajo (CSS; hay que recalcular el hash de estilo) | Se implementa |
| 4 | Accesibilidad de los informes clásicos: `scope` en `th`, `main`, salto de contenido, `prefers-reduced-motion` y contraste medido (`omega/reporting.py`, `omega/report.css`) | Medio | Bajo | Bajo | Se implementa |
| 5 | Trazabilidad para auditoría: bloque con huellas SHA-256 de los artefactos, motores y límites en HTML y PDF, y aviso explícito cuando falta commit o huella de la fuente (`omega/reporting.py`, `omega/web/informe/informe_completo.py`) | Alto | Medio | Medio (texto de terceros: se escapa todo y se tapan secretos) | Se implementa |

## Qué se implementa

Las cinco, cada una en su commit con pruebas escritas antes. Si el tiempo apremia, el orden de corte es 5, 3, 4 (el
1 y el 2 aportan más). Todas conservan: versiones guardadas inmutables (prueba explícita de que una versión guardada
antes del cambio mantiene contenido y huella), JSON solo aditivo, CSP estricta, texto de terceros escapado y secretos
tapados.

## Qué queda para después

- Gráficos simples en PDF (barras por severidad) y capturas de pruebas curl dentro del PDF: requiere dibujar
  vectores a mano en `omega/pdf.py`; valor medio, riesgo medio.
- Índice del PDF y marcadores para informes de miles de hallazgos: depende de la mejora 1.
- Textos de remediación específicos por regla (Trivy, Checkov, Semgrep) y enlaces de referencia en
  `omega/web/informe/analisis.py`: alto valor, pero es contenido que hay que revisar regla por regla; mejor como
  tarea aparte.
- Columnas de responsable y esfuerzo en remediación: necesita datos que hoy no existen (nuevo campo y posible cambio
  de base).
- Unificar paleta y términos entre los clásicos y el portable.
- Reducir el peso del portable con miles de hallazgos (hoy 2,89 MB con 5000): paginar o resumir fragmentos.
- Prueba de orden de tabulación y lector de pantalla en navegador.
