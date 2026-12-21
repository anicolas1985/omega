# Motores de secretos: Gitleaks y TruffleHog

Estado: integración implementada; falta publicar las imágenes en el runner OMEGA y registrar sus digests.

## Diseño

- Gitleaks `v8.30.1` (MIT) y TruffleHog `v3.100.1` (AGPL-3.0) se descargan desde sus releases oficiales como archivos Linux amd64. El workflow valida SHA-256 antes de extraerlos y construir imágenes OMEGA derivadas de la base histórica fijada por digest.
- Ambos motores corren en Jobs sin red y con el repositorio montado en solo lectura. TruffleHog usa `--no-verification` y no consulta servicios con las credenciales encontradas.
- Los informes brutos viven solo en `/tmp` durante el escaneo. El artefacto persistido conserva regla, detector, ruta relativa y línea; descarta `Secret`, `Match`, `Raw`, `RawV2`, `Redacted` y contexto de texto.
- Los motores se agregaron al catálogo, controles de usuario, búsqueda, workflow de publicación y listas cerradas de imágenes, comandos y volúmenes de la política de admisión.

## Activación pendiente

El workflow `omega · imagen: motores adicionales` publica motores desde `main` y genera artefactos `lock-gitleaks` y `lock-trufflehog`. Incorporar los dos digests de esos artefactos en `omega/extended_lock.json` y volver a publicar el backend para habilitar los controles.

La política CEL se actualizó, pero queda pendiente ejecutar `ops/omega/test-admission.sh` contra un clúster de prueba. La prueba CEL local no pudo arrancar en este entorno porque faltan `PyYAML` y `celpy`.

## Historial completo de Git (Gitleaks)

- Si la fuente trae la carpeta `.git` (en la raíz del ZIP o dentro de su única carpeta raíz), el motor Gitleaks
  corre además `gitleaks git --log-opts=--all`, sin red y con las mismas reglas propias de OMEGA. **No ejecuta git
  sobre el `.git` recibido**: el `.git` de un ZIP es entrada no confiable (un `.git/config` con `diff.<x>.textconv` y un
  `.gitattributes` con `* diff=x` hacen que `git log -p` ejecute un comando, reproducido con git 2.50.1). El motor arma
  una copia limpia con solo `objects` (objetos sueltos y packs por nombre exacto), `refs`, `packed-refs` y `shallow`,
  con un `HEAD` propio: sin `config`, `info/attributes`, `hooks`, `info/grafts`, alternates, commit-graph ni ningún otro
  archivo. Se rechaza (error técnico del motor, nunca «sin secretos») un `.git` con enlaces simbólicos, archivos
  especiales, sin `objects` o `refs`, con más de 20.000 archivos o más de 1 GiB. Ya no se usa `safe.directory=*`, el
  entorno de gitleaks no hereda variables `GIT_*` y git corre sin configuración global ni de sistema.
  La copia se arma en `/salida` (volumen de trabajo) y no en `/tmp`: el tmpfs de 512 MiB no alcanza para un `.git` de
  hasta 600 MiB, y los enlaces duros no sirven entre volúmenes. Se borra al terminar. Cada hallazgo del historial guarda
  el commit (SHA de 40 caracteres), nunca el valor. Cada hallazgo del historial guarda el commit (SHA de 40 caracteres), nunca el valor.
- El artefacto declara `history`: `completo`, `sin_git` (la fuente no trae `.git`) o `sin_binario_git` (la imagen
  no trae `git`). Si no es `completo`, el informe lo dice en sus limitaciones.
- Dos formas de traer el historial (decisión de Gaby, 19/12/2026: las dos):
  - **ZIP con `.git`**: conviene `git gc` antes de comprimir (el ZIP admite hasta 10.000 archivos).
  - **Fuente Git con «Incluir el historial de Git»** (`history: true` en `/api/v3/inspect-git`): el Core corre
    `git clone --single-branch` (historial completo de la rama), fija el commit que confirmó la API y empaqueta árbol
    y `.git` en la entrada ZIP. El token viaja por `GIT_CONFIG_*` (no en argumentos), sin redirecciones, solo https
    y sin hooks. Límites: 600 MiB comprimidos, 10.000 archivos y 10 minutos. En GitHub se rechaza antes de clonar si
    el tamaño declarado supera el máximo. Durante el clon, cada segundo se mide el directorio de destino (acotado a
    100.000 entradas) y, si supera 2 GiB sin comprimir (el tope de descompresión que valida el ZIP; los 600 MiB son
    comprimidos y no se pueden medir antes de empaquetar) o los 10 minutos, se mata el grupo de procesos de git y se
    borra el clon parcial. El tope se mide cada segundo, por lo que puede excederse brevemente. La salida de git se
    descarta: el token no llega a mensajes ni logs. Requiere `git` en la imagen del backend y egress del Core a `github.com`.
  - Sin la casilla, la fuente Git sigue bajando como zipball (sin historial). Las programaciones no la usan todavía.
- No agrega Jobs ni almacenamiento: corre dentro del Job de Gitleaks y el reporte bruto vive en `/tmp`.
- TruffleHog sigue en modo `filesystem`: su modo `git` clona en `/tmp` y podría superar el tope de 512 MiB.
