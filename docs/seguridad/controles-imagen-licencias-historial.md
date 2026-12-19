# Escaneo de imagen, política de licencias y secretos en el historial de Git

Tres controles que faltaban. Cada uno reutiliza un motor existente; ninguno agrega red a los motores ni sube
el pedido de `ephemeral-storage` de 768 MiB por Job (ADR-002).

## Política de licencias (control `licenses`)

- **Motor:** ninguno nuevo. La política se evalúa en el Core sobre el SBOM CycloneDX que ya genera cdxgen.
- **Política:** `OMEGA_LICENCIAS_PROHIBIDAS` (Core), prefijos SPDX separados por comas. Por defecto
  `AGPL,GPL,SSPL,BUSL,CC-BY-NC`. `GPL` no alcanza a `LGPL`. Vacío desactiva las prohibiciones.
- **Expresiones:** `A OR B` infringe solo si todas las alternativas están prohibidas; `A AND B` y `A WITH X`
  infringen si alguna parte lo está.
- **Resultado:** un hallazgo de severidad alta por componente con licencia prohibida (capacidad «Licencias»).
  Los componentes sin licencia declarada se cuentan en las limitaciones del informe: cdxgen corre con
  `--no-install-deps` y sin red, así que solo ve las licencias que traen los manifiestos o lockfiles.
- **Excepciones:** las de siempre (`omega/excepciones.py`), sobre el hallazgo.
