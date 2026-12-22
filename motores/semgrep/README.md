# Motor semgrep

SAST con Semgrep 1.184.0, solo Semgrep: la imagen no trae Opengrep ni envoltorio. Los flujos de datos entre archivos los resuelve el motor propio `opengrep` (`motores/opengrep`), que corre en paralelo.

- Contrato: `omega/engines.py`, `CONTRACTS["semgrep"]`. Comando `semgrep scan --config /reglas/omega.yml ... --sarif --output /salida/semgrep.sarif --metrics off`; sin cambios.
- Reglas: `reglas.yml` (`/reglas/omega.yml`) y `reglas-ruidosas.yml` (`/reglas/omega-ruidoso.yml`). Las reglas taint entre archivos (`omega-flujo-*`) viven en `motores/opengrep/reglas-flujos.yml`.
- Imagen: `omega-v2-semgrep`, construida desde la raíz: `docker build -f motores/semgrep/Dockerfile .`. La publica `.github/workflows/omega-semgrep-imagen.yml`.
- Historia: hasta el PR 2 un envoltorio corría Opengrep en una segunda pasada y unía el SARIF (`omegaPasadas`, `omegaEngines`). La evidencia vieja con esas propiedades se sigue leyendo. Ver `docs/seguridad/opengrep-integracion.md`.
