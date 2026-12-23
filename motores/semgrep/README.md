# Motor semgrep

SAST con Semgrep 1.184.0, solo Semgrep: sin Opengrep ni envoltorio. Los flujos de datos entre archivos los resuelve el motor propio `opengrep` (`motores/opengrep`), que corre en paralelo.

- Contrato: `omega/engines.py`, `CONTRACTS["semgrep"]`. Comando `semgrep scan --config /salida/reglas_omega.yml ... --sarif --output /salida/semgrep.sarif --metrics off`.
- Reglas: `reglas.yml` y `reglas-ruidosas.yml`. La imagen oficial no las trae: el backend las copia a `/opt/omega/motores/semgrep/` y el Job de transferencia (`omega/transfer.py`, `prepare`) las escribe en el volumen como `/salida/reglas_omega.yml` y `/salida/reglas_ruidosas.yml`. Las reglas taint entre archivos (`omega-flujo-*`) viven en `motores/opengrep/reglas-flujos.yml`.
- Imagen: la oficial `docker.io/semgrep/semgrep` (variante nonroot, 1.184.0) fijada por digest en `omega/engines.py` (`SEMGREP_NATIVE_IMAGE`). No hay imagen propia. `.github/workflows/omega-semgrep-imagen.yml` solo prueba esa imagen con las reglas montadas.
- Historia: hasta el PR 2 un envoltorio corría Opengrep en una segunda pasada y unía el SARIF (`omegaPasadas`, `omegaEngines`). La evidencia vieja con esas propiedades se sigue leyendo. Ver `docs/seguridad/opengrep-integracion.md`.
