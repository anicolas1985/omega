---
name: presidio-pii-review
description: "Clasificar datos personales y evaluar desidentificación con datos sintéticos."
---
# presidio-pii-review
Procedimiento propio de AI-Core; no es una skill oficial ni una herramienta instalada.

## Método
Revisar esquemas, etiquetas y flujos autorizados, no valores personales reales. Para evaluar detección, usar exclusivamente fixtures sintéticos. Considerar identificadores locales y falsos positivos; no presumir que el producto soporta todos los formatos locales. Si Presidio no está disponible, informar revisión conceptual, no escaneo ejecutado.

## Entrega
Categorías, ubicaciones sin valores, propósito, controles y cobertura no comprobada.
Aplicar AGENTS.md y mantener solo lectura salvo autorización. No repetir evidencia vigente.
