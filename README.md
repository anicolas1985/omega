# Omega

Versión 1.5.5

Omega es la última letra del alfabeto griego, y de ahí viene el nombre: es el último control del ciclo de creación. Revisa el código que ya está escrito, por fuera del pipeline y sin frenar a nadie, y deja a la vista lo que se pasó en las etapas anteriores.

Clona repos de GitHub, los analiza con herramientas gratuitas de código abierto y arma un informe por repo, un informe único de todos y el paquete para DefectDojo. No bloquea nada: solo informa.

Todo corre en Docker. Cada tarea (bajar bases, clonar, escanear, enviar) levanta un contenedor efímero que se borra al terminar. En el servidor solo hacen falta Docker Engine y estos scripts.

## Uso rápido

```bash
git clone https://github.com/anicolas1985/omega.git ~/omega && cd ~/omega
./construir.sh                       # construye y verifica la imagen (una vez por versión)
./actualizar_bases.sh                # baja las bases (opcional: escanear.sh las baja si faltan o tienen más de 24 h)
./clonar.sh --demo                   # prepara el repo de prueba incluido
./escanear.sh demo/repo-demo         # escanea
```

Con repos reales:

```bash
./clonar.sh dueño/repo otro-dueño/otro-repo     # pide el token sin mostrarlo
./escanear.sh -t                                 # escanea todos los descargados
export DD_URL="https://defectdojo.tuempresa.com"
./enviar_defectdojo.sh --probar                  # prueba conexión y token
./enviar_defectdojo.sh                           # sube el último escaneo de cada repo
```

Cada script muestra su ayuda con `-h`.

## Dónde queda cada cosa

Todo vive en `~/omega-datos` (se cambia con `OMEGA_DATOS`):

| Carpeta | Contenido | Cómo la ve el contenedor |
| --- | --- | --- |
| `repos/` | Repos para escanear: clonados, copiados a mano o subidos como .zip desde la web | Solo lectura al escanear |
| `bases/` | Bases de Trivy y Grype, caché de KEV y EPSS | Lectura y escritura |
| `trabajo/` | Copia aislada de cada repo durante el escaneo; se borra al terminar | Lectura y escritura |
| `informes/` | Un escaneo por carpeta `<repo>/<fecha>_<commit>`, su `.zip` y `informe_global.html` | Lectura y escritura; solo lectura al enviar |
| `config/` | Programación de escaneos, ajustes y estado del programador | Lectura y escritura solo para la web |
| `historial/` | Registro y log de cada corrida programada | Solo lectura para la web |
| `secretos/` | Tokens y proxy para los escaneos programados, legibles solo por tu usuario | Ningún contenedor la ve; el programador pasa cada token por stdin |

## Colecciones e importación masiva

Una **colección** agrupa varios repos sin moverlos en disco. Un mismo repositorio puede pertenecer a varias colecciones; conserva un único historial y su identidad en DefectDojo. En la web, abrí **Colecciones** para crear un grupo, asignar o quitar repos y ver su consolidado. El informe global sigue mostrando todos los repositorios.

En **Repos → Subir**, seleccioná una colección opcional y elegí **Un repositorio** o **Varios repositorios**, con archivo `.zip` o `.tar.gz`. En modo múltiple, el comprimido debe tener **al menos dos carpetas en la raíz** y cada una representa un repo. No se aceptan archivos sueltos en esa raíz. Los nombres repetidos reciben sufijos; nunca se sobrescriben repos existentes.

**Vista previa de importación masiva:** Omega almacena el comprimido en staging oculto durante un máximo de 30 minutos y presenta las carpetas detectadas, nombres finales, cantidad de archivos y tamaños declarados. Elegí **Confirmar importación** para extraer y registrar o **Cancelar** para descartar el archivo. Antes de confirmar no se crean repositorios. Se revalidan los nombres, la integridad SHA-256 y el contenido al confirmar; si cambió una colisión de nombre, se pide volver a subir el archivo. El modo individual conserva su carga directa sin vista previa.

```text
equipo-pagos.tar.gz
├── api-pagos/
│   └── src/
└── front-pagos/
    └── package.json
```

El mismo importador seguro está disponible en la CLI del contenedor persistente. Para importar sin subir por la web, copiá el archivo a una carpeta oculta dentro del bind mount (así no aparece como un repo) y ejecutá:

```bash
mkdir -p ~/omega-servicio/repos/.cargas
cp equipo-pagos.tar.gz ~/omega-servicio/repos/.cargas/
cd ~/omega-servicio
docker compose exec -T omega omega importar /datos/repos/.cargas/equipo-pagos.tar.gz --modo varios --coleccion pagos
```

El ID de la colección (por ejemplo `pagos`) debe existir previamente; podés crearlo desde la web. Si omitís `--coleccion`, los repos quedan sin agrupar. Para importar un solo repo: `--modo uno` y opcionalmente `--nombre nombre-repo`.

Límites por archivo: **500 MB comprimidos, 2 GB descomprimidos, 200 000 entradas**, reserva mínima de disco y limpieza ante errores. Se rechazan rutas que escapen del directorio, no se extraen enlaces ni dispositivos y se registra el origen y SHA-256. Estos controles aplican a la CLI y la web; no descomprimas archivos no confiables manualmente en el bind mount.

### Acceder al contenedor

Omega sigue desplegado en **Docker Compose**, no en un Pod de Kubernetes:

```bash
cd ~/omega-servicio
docker compose exec omega sh
ls -lah /datos/repos /datos/informes /datos/config
```

La carpeta persistente `~/omega-servicio/repos/` está montada como `/datos/repos/`. Para transferencias desde Ganimede, trabajá con ese bind mount; no guardes datos en el filesystem efímero del contenedor. Los informes y la configuración persisten en el volumen Docker `omega-datos`.

## Productos de DefectDojo

Por defecto, cada repo llega a DefectDojo como un producto con su mismo nombre. Para agrupar repos en un producto o asignarles responsable, copiá el ejemplo y editalo antes de escanear:

```bash
cp productos.ejemplo.json ~/omega-datos/informes/productos.json
```

Cada clave es el nombre del repo, el que aparece después de la barra en `./escanear.sh -l`. El valor puede ser solo el nombre del producto o un objeto con `producto` y `responsable`.

## Escaneos programados y web de gestión

Omega puede quedar funcionando solo en el servidor, fuera de cualquier pipeline. Desde una web indicás qué repos escanear, cada cuánto (semanal, cada 15 días o mensual), a qué hora y si los resultados se envían a DefectDojo.

```bash
./construir.sh               # la web viene incluida en la imagen
./programar.sh tokens        # guarda los tokens de GitHub y DefectDojo, legibles solo por tu usuario
./programar.sh instalar      # activa el programador: revisa la programación cada minuto
./web.sh iniciar             # levanta la web en http://127.0.0.1:8080 del servidor
```

Desde tu PC: `ssh -L 8080:127.0.0.1:8080 USUARIO@SERVIDOR` y abrí http://localhost:8080. La web escucha solo dentro del servidor; el túnel SSH es la forma de entrar.

| Pieza | Qué hace | A qué tiene acceso |
| --- | --- | --- |
| Web (contenedor `omega-web`, siempre prendido) | Agregar, editar, pausar y sacar repos; "Escanear ahora"; historial; ajustes | Edita solo `config/`. Ve `historial/` e `informes/` en solo lectura. No tiene tokens ni acceso a Docker |
| Programador (`programador.py`, lo lanza cron cada minuto) | Para cada repo que venció corre clonar, escanear y, si está activado, enviar; de a uno | Lee los tokens de `secretos/` y pasa cada uno a un solo contenedor por stdin |
| Contenedores de cada tarea | Los mismos de siempre, efímeros | Los mismos de siempre |

- El horario es el del servidor. Un repo nuevo se escanea por primera vez en su primera fecha programada; para no esperar, "Escanear ahora".
- El envío a DefectDojo se activa o desactiva en Ajustes, junto con la URL, el tipo de producto y un prefijo opcional para pruebas.
- Cada corrida queda en `historial/` con su log; `./programar.sh estado` muestra las últimas y `./programar.sh desinstalar` apaga el programador sin borrar nada.

## Herramientas incluidas

cdxgen (SBOM y CBOM), Trivy, Grype, OSV-Scanner (con base offline), Checkov, Semgrep con `reglas/reglas_datos.yaml`, Bearer, OpenSSF Scorecard (modo local), zizmor (workflows de GitHub Actions) GuardDog (código malicioso) y Presidio (presencia probable de PII). Las versiones están fijadas en `versiones.env`. Lo que quedó instalado en la imagen se ve con `docker run --rm omega:1.5.2 versiones`.

## Variables

| Variable | Para qué | Valor por defecto |
| --- | --- | --- |
| `OMEGA_DATOS` | Carpeta de datos | `~/omega-datos` |
| `OMEGA_IMAGEN` | Nombre de la imagen | `omega:1.5.2` |
| `OMEGA_MEMORIA` | Memoria máxima por contenedor | `6g` |
| `OMEGA_CPUS` | CPU máximas por contenedor | todas las del servidor |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | Proxy de salida; se pasan al build y a cada contenedor | sin proxy |

Si el proxy inspecciona TLS, la CA corporativa va en `certs/` (ver `certs/LEEME.md`).

## Estructura del repo

| Ruta | Qué es |
| --- | --- |
| `Dockerfile` | Build multi-stage: binarios verificados por sha256, Node con cdxgen, Python con Checkov y Semgrep, imagen final sin root |
| `versiones.env` | Versiones fijadas de imágenes base y herramientas |
| `construir.sh`, `actualizar_bases.sh`, `clonar.sh`, `escanear.sh`, `enviar_defectdojo.sh` | Scripts del servidor; cada uno lanza su contenedor |
| `programador.py`, `programar.sh` | Escaneos programados: el programador que lanza cron y su instalación |
| `web.sh`, `escaner/web.py` | Web de gestión de la programación, el historial y los ajustes |
| `lib/comun.sh` | Opciones de aislamiento comunes a todos los contenedores |
| `docker/` | Lo que usa el build y las tareas que corren dentro del contenedor |
| `escaner/`, `scan.py`, `informe.py`, `diagramas.py` | Código del escáner (Python, solo biblioteca estándar) |
| `reglas/reglas_datos.yaml` | Reglas propias de datos sensibles bancarios para Semgrep |
| `productos.ejemplo.json` | Ejemplo de asignación de repos a productos de DefectDojo |
| `prueba/repo-demo/` | Repo con fallas puestas a propósito para verificar cada carril |
| `tests/` | Pruebas: `python3 -m unittest` |

## Seguridad

- Los contenedores corren sin root, con el sistema de archivos de solo lectura, sin capabilities (`--cap-drop ALL`), con `no-new-privileges` y con límites de memoria, CPU y procesos.
- Cada token llega a un solo contenedor y por la entrada estándar: el de GitHub al que clona y el de DefectDojo al que envía. No pasan por variables de entorno, argumentos ni archivos. El contenedor que escanea no recibe ninguno.
- Los repos se montan en solo lectura y se escanea una copia aislada, sin enlaces que salgan del repo.
- Los scripts se niegan a correr como root. El usuario que los corre tiene que estar en el grupo `docker`, que equivale a root en ese servidor: usar un servidor dedicado al escaneo.
- Los resultados son información sensible: muestran por dónde se puede atacar una aplicación. Tratar `informes/` y cada `.zip` con el mismo cuidado que el código fuente.

## PII: Presidio integrado y Privado opcional

El grupo **Datos** ejecuta Semgrep y **Presidio** dentro de Omega. Presidio reconoce candidatos de DNI, CUIT/CUIL, CBU, email, teléfono y tarjeta en archivos de texto; sus salidas solo registran entidad, archivo, línea y puntaje. El hallazgo es **informativo**: no demuestra exposición, legalidad del tratamiento ni fuga. No se admiten valores de PII en informes; las líneas coincidentes se ocultan en los fragmentos de código. La cobertura queda **parcial** si se superan límites de tamaño o cantidad de resultados.

La imagen incorpora el modelo spaCy inglés de forma local. No garantiza identificación lingüística completa en español, ni análisis de PDFs o imágenes. La validación de CI se hace con datos sintéticos y el motor sin red; no envía repositorios a servicios de PII externos.

**Privado OSS** se integra mediante un **puente externo opt-in**: el script de host `scripts/privado_oss.sh` ejecuta el CLI del fabricante con Docker, pero el servicio Omega **NO** recibe el socket Docker. El resultado bruto se transmite por stdin al comando `omega privado importar` y se sanea **antes** de persistirlo en informes. Solo conserva tipo de flujo, identificador hash, archivo relativo y línea. No se persisten valores PII, extractos, terceros concretos ni fuentes con datos personales. Después pasa por deduplicación, priorización, informes y DefectDojo, con severidad informativa y cobertura marcada como **parcial** cuando se omiten dependencias o ubicaciones. El flujo no demuestra una fuga confirmada.

**La ejecución no está habilitada automáticamente.** Primero deben validarse en Ganimede la versión del CLI y la imagen Docker, la telemetría, las dependencias y la salida de red. La herramienta usa una imagen del fabricante y `--skip-upload` NO equivale a aislamiento de red; `--skip-dependency-download` reduce cobertura. Por eso el script exige explícitamente `OMEGA_PRIVADO_HABILITADO=1` y `OMEGA_PRIVADO_EGRESO_VALIDADO=1`. Se requiere Privado CLI instalado en el **host** y acceso a Docker únicamente para ese ejecutor. Al desplegar una versión que contenga esta integración, el pipeline copia `scripts/privado_oss.sh` a `~/omega-servicio/privado_oss.sh`, sin ejecutarlo ni habilitarlo.

Ejemplo, **solo después de validar esos controles**:

```bash
cd ~/omega-servicio
OMEGA_PRIVADO_HABILITADO=1 OMEGA_PRIVADO_EGRESO_VALIDADO=1 ./privado_oss.sh backend
```

`backend` debe coincidir con el nombre de la carpeta en `~/omega-servicio/repos/` y tener un escaneo de Omega finalizado. `omega privado ultimo backend` devuelve el ID del último escaneo y `omega privado importar backend <ID>` acepta el JSON de Privado **solo por stdin**. Si cambia el último escaneo durante el proceso, la importación se rechaza.

La deduplicación propia de Privado se conserva; su opción `--disable-deduplication` no se utiliza. Luego `escaner/dedupe.py` aplica la deduplicación de Omega por regla y ubicación. Esto no hace correlación semántica automática entre Bearer y Privado.

## Matriz de protección: evidencia y alcance

La matriz identifica tipos de datos a partir de endpoints, Bearer Dataflow, Presidio, reglas de datos y hallazgos de Privado OSS. **Identificado no equivale a expuesto, y no identificado no equivale a ausente**. Los flujos de Privado cuyo identificador original fue saneado se agrupan en «Datos por clasificar»; no se inventa una clasificación precisa.

Una marca de **verificado** requiere evidencia suficiente del control. La ausencia de alertas, una URL HTTPS aislada, referencias a gestores de secretos, hashes o cookies HttpOnly generan como máximo un indicio o un estado no verificable, nunca cumplimiento confirmado de todo un tipo de dato. Se preserva el detalle de los hallazgos y las fuentes.

La web ofrece «Solo identificados» y «Todas las categorías»; el informe HTML autónomo incluye el inventario completo. Para informes anteriores se reconstruye la matriz con la nueva lógica sin volver a escanear el repositorio, usando las evidencias persistidas que estén disponibles.

## Publicar una versión

Se publica subiendo `VERSION` en `main` (por ejemplo, de `1.5.5` a `1.5.6`). Ese mismo run del workflow `Imagen` prueba el código, construye la imagen candidata y corre las pruebas de humo y el autoescaneo. Si todo pasa, publica en GHCR **esa misma imagen** (por digest, sin reconstruir), crea el tag `vX.Y.Z` y el GitHub Release sobre ese commit, y despliega en el runner `omega`. No hace falta crear el tag a mano ni esperar un segundo run.

Un push a `main` sin cambio de `VERSION` solo valida. Un pull request nunca publica. Si falla el despliegue (por ejemplo, porque el servidor estaba apagado), alcanza con **Re-run failed jobs** en ese run: no se repite nada de lo que ya pasó.

Un tag puesto a mano sigue funcionando: el run del tag solo comprueba que el mismo commit tenga un run de `main` en verde y su imagen en el registro, publica y despliega. No vuelve a ejecutar pruebas, reconstrucción ni autoescaneo.
