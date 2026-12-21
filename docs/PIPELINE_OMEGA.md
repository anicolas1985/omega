# Invocar OMEGA desde CI

El runner necesita Python 3, conectividad al Core y una cuenta técnica de OMEGA con permisos para evaluar y leer resultados. Configurar OMEGA_URL, OMEGA_USER y OMEGA_PASSWORD con el almacén de secretos del CI. Usar HTTPS o un túnel por loopback. Este cliente reutiliza la API con sesión existente.

Ejemplo desde un checkout, con el cliente incluido en este repositorio:

```sh
git archive --format=zip --output="$RUNNER_TEMP/source.zip" HEAD
python3 ops/omega/omega-ci.py --zip "$RUNNER_TEMP/source.zip" \
  --branch "$GITHUB_REF_NAME" --check checkov-dockerfile --fail-on alta
```

Para analizar otro producto, instalar el cliente desde una revisión de OMEGA controlada por el pipeline y generar el ZIP desde el checkout del producto. Ejecutar el paso autenticado con una definición de workflow de confianza. El ZIP contiene los archivos versionados del commit. El cliente acepta hasta 20 MiB por ZIP; el Core admite hasta 600 MiB. Agregar `--repository-id` para asociar el resultado a un repositorio del catálogo. Repetir `--check` para seleccionar varios controles aplicables.

Para evaluar cambios en un Pull Request sin bloquear por deuda histórica, combinar `--repository-id`, `--baseline-branch` (por ejemplo `desa` o `main`) y `--only-new`:

```sh
python3 ops/omega/omega-ci.py --zip "$RUNNER_TEMP/source.zip" \
  --repository-id "$OMEGA_REPO_ID" --branch "$GITHUB_HEAD_REF" \
  --baseline-branch "$GITHUB_BASE_REF" --only-new --check semgrep --fail-on alta
```

`--only-new` exige `--baseline-branch`: sin la rama base el cliente termina con código 1 y el motivo, antes de crear la evaluación. Sin ella la comparación caería en la última evaluación del repositorio, que al reintentar el job de un PR es la del propio PR, y el hallazgo pasaría como si ya existiera.

Cuando existe una evaluación previa en la rama base, `--only-new` aplica `--fail-on` únicamente a los hallazgos nuevos (excluyendo excepciones activas). Si aún no hay evaluación base para ese repositorio, el cliente emite un aviso por stderr y evalúa todos los hallazgos activos. Un reintento del mismo PR se compara siempre contra la rama base, no contra el intento anterior.

La evaluación base tiene que estar en estado `succeeded`: una `partial` (con motores sin evidencia) no sirve de base, porque le faltarían hallazgos y los dejaría pasar como nuevos o como viejos según el caso.

**Quién elige la rama base.** La rama base la fija el cliente con `--baseline-branch`; OMEGA no verifica que sea la rama protegida del repositorio. Quien pueda editar el workflow del PR puede apuntar la base a una rama propia que contenga el hallazgo y así dejarlo pasar con `--only-new`. Control compensatorio recomendado: tomar el valor de `github.base_ref` en un workflow protegido (CODEOWNERS sobre `.github/workflows/`, ramas protegidas y revisión obligatoria de los cambios al workflow) y no de entradas editables del PR. Fijar la rama base por configuración del repositorio en OMEGA queda como decisión de producto pendiente.

El cliente imprime el ID en stderr al crear la evaluación y un resumen JSON en stdout al obtener un resultado terminal. El código 0 indica cobertura completa dentro de la política elegida. El 1 indica evaluación incompleta o falla técnica, incluido timeout. El 2 indica violación de la política: hallazgos que alcanzan el umbral de severidad (contrato de la especificación v1, §6). El umbral lo decide OPA con `policies/omega_gate.rego` sobre el `manifest.run.json` que el cliente escribe en `$RUNNER_TEMP`; la acción instala OPA fijado por SHA-256 (`.github/actions/opa`). Sin OPA, con la política ausente (directorio sin `omega_gate.rego` o paquete distinto) o con una salida que no es JSON el resultado es 1, nunca aprobado. El mismo gate corre en el Core antes de cada paso de una prueba curl: exige https, host en la lista, ninguna IP de loopback, RFC1918, metadata, compartida (100.64.0.0/10), de pruebas (198.18.0.0/15), reservada (192.0.0.0/24, 240.0.0.0/4) ni multicast (224.0.0.0/4), con el host tomado del parseo de Python, timeout de 10 s como máximo y cabeceras sensibles tapadas. Un hallazgo de severidad `indeterminada` (o con una severidad que la política no reconoce) cuenta como `media` para el umbral, definido en `indeterminada_equivale_a` de la política: bloquea con `--fail-on media` o `baja`, no con `alta` ni `critica`. La política acepta también las escrituras `critical`, `high`, `medium`, `low` y las mayúsculas; `informativa` nunca bloquea. Sin `--fail-on`, el paso informa hallazgos sin bloquear por severidad y el cliente lo avisa por stderr ("Aviso: sin --fail-on..."); un job que debe bloquear tiene que pasar `--fail-on`. El timeout de espera por defecto es de 900 segundos. El timeout de red de una petición en curso es de 30 segundos.

Para retomar la espera sin crear otra evaluación:

```sh
python3 ops/omega/omega-ci.py --resume "$OMEGA_EVALUATION_ID" --fail-on alta
```

## GitHub Actions

Desde otro repositorio con acceso de lectura a OMEGA, invocar la acción compuesta desde un job que tenga conectividad al Core. Reemplazar COMMIT_OMEGA por el SHA de la versión integrada. El paso anterior debe generar el ZIP desde el checkout que se desea evaluar.

```yaml
- name: Evaluar infraestructura
  id: omega
  uses: anicolas1985/omega/.github/actions/omega-evaluate@COMMIT_OMEGA
  with:
    url: ${{ vars.OMEGA_URL }}
    username: ${{ secrets.OMEGA_USER }}
    password: ${{ secrets.OMEGA_PASSWORD }}
    archive: ${{ runner.temp }}/source.zip
    checks: checkov-dockerfile,checkov-secrets
    branch: ${{ github.head_ref || github.ref_name }}
    fail-on: alta
```

El output `steps.omega.outputs.evaluation-id` permite recuperar la corrida aunque se interrumpa la espera.

## Espejo de Docker Hub en la CI hospedada

Los runners `ubuntu-24.04` de GitHub comparten IP y Docker Hub puede responder `401` o `429` en `auth.docker.io`, lo que rompe los `FROM` de `docker.io` aunque el código esté bien. La acción local `.github/actions/espejo-docker-hub` configura `https://mirror.gcr.io` (espejo anónimo de Google) en `registry-mirrors` del daemon, fusionando el `daemon.json` existente. Se usa en `omega-ci-cd.yml` (`probar` y `publicar`), `omega-bases.yml`, `omega-dast-imagen.yml` y `omega-semgrep-imagen.yml`. Si el espejo no se puede configurar, emite un aviso y el build sigue sin él.

- La integridad la da el digest: las imágenes base están fijadas con `@sha256:...`, así que el espejo solo transporta bytes que el daemon verifica.
- La construcción local del Core reintenta hasta 3 veces (esperas de 20 y 40 s).
- Alternativa autenticada: el dueño del repo crea el secreto `DOCKERHUB_TOKEN` y el job ejecuta `docker login -u <usuario> --password-stdin` antes de construir. La acción no maneja credenciales.
