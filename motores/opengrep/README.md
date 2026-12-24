# Motor opengrep

Flujo de datos entre archivos (taint interfile) con Opengrep 2.2.0 (LGPL-2.1). Es un motor propio, separado de Semgrep, y corre en paralelo con él.

- Contrato: `omega/engines.py`, `CONTRACTS["opengrep"]`. Comando: `opengrep scan --config /reglas/omega-flujos.yml --enable-interfile --jobs 2 --sarif --output /salida/opengrep.sarif --quiet /repo`. Sin dependencias en el DAG. `--jobs 2` iguala el límite de CPU del Job; sin `--metrics`, que Opengrep rechaza.
- Reglas: `motores/opengrep/reglas-flujos.yml`, copiada como `/reglas/omega-flujos.yml`.
- Reglas OWASP: `motores/opengrep/reglas-owasp/*.yml` (generadas con `generar.py` desde opengrep-rules, modo informativo), copiadas en `/reglas/owasp/`. El comando del contrato todavía no las usa. Ver `docs/seguridad/opengrep-reglas-owasp.md`.
- Reglas LLM: `motores/opengrep/reglas-llm/*.yml` (31 reglas propias para aplicaciones con LLM, OWASP LLM Top 10 2025, informativas), copiadas en `/reglas/llm/`. El comando del contrato todavía no las usa. Ver `docs/seguridad/opengrep-reglas-llm.md`.
- Reglas de autenticación: `motores/opengrep/reglas-auth/*.yml` (9 reglas propias de endpoints sin autenticación para ASP.NET Core, Spring, Express, FastAPI, Flask y DRF, informativas), copiadas en `/reglas/auth/`. El comando del contrato las carga con `--config /reglas/auth`. Ver `docs/seguridad/opengrep-reglas-auth.md`.
- Imagen: `omega-v2-opengrep`, construida desde la raíz del repositorio: `docker build -f motores/opengrep/Dockerfile .`. La publica `.github/workflows/omega-opengrep-imagen.yml` tras verificar el binario con Cosign.
- Estado: deshabilitado. No tiene entrada en `omega/extended_lock.json`; se habilita en el PR 3 junto con la imagen nueva de Semgrep. Ver `docs/seguridad/opengrep-integracion.md`.
- Biblioteca de reglas: el catálogo `omega/catalogo_reglas.json` se regenera con `python3 -m omega.catalogo_reglas` y cada regla puede ser informativa, bloqueante o deshabilitada desde Ajustes. Ver `docs/seguridad/biblioteca-reglas.md`.
