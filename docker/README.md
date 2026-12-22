# Instalación Docker retirada

Docker Compose ya no es una modalidad admitida para instalar OMEGA. La arquitectura exige instalar Argo CD primero y desplegar todos los componentes del proyecto mediante Applications administradas en Git. `docker/instalar.sh` termina con un mensaje de error para evitar una instalación fuera de Argo CD. Esta guía se conserva únicamente como referencia histórica.

Esta guía instala OMEGA completo en una sola máquina con Docker: la interfaz, el Worker y los motores de escaneo. El despliegue en Kubernetes (`infra/`, `ops/`) no cambia y no se usa en este modo.

## Requisitos

| Requisito | Detalle |
|---|---|
| Docker Engine 26 o posterior | Hace falta la API 1.45 para montar subcarpetas de volúmenes. En Windows y macOS, Docker Desktop 4.29 o posterior. |
| Docker Compose v2 | El comando `docker compose`. |
| Bash | Linux, macOS o WSL2 en Windows. |
| Memoria | 8 GiB o más para Docker. Con menos, bajá `OMEGA_MAX_MOTORES` a 1. |
| Disco | Unos 30 GiB libres. Las imágenes de los motores ocupan entre 15 y 20 GiB. |
| Acceso a `ghcr.io` | Las imágenes de los motores se descargan de GitHub Container Registry. Los paquetes son privados por defecto: necesitás un token de GitHub con permiso `read:packages` y acceso al repositorio `anicolas1985/omega`. |

## Instalación

```bash
git clone https://github.com/anicolas1985/omega.git
cd omega
docker/instalar.sh
```

El instalador hace estos pasos:

1. Verifica Docker, Compose, la versión de la API, la memoria y el disco.
2. Crea `docker/.env` con valores para una sola máquina. Si ya existe, lo conserva.
3. Genera la contraseña del usuario `admin` en `docker/secretos/admin-password`.
4. Construye la imagen del backend con el código del repositorio.
5. Descarga las imágenes de los motores, fijadas por digest. Si `ghcr.io` pide credenciales, te pide usuario y token. También podés pasarlos en `GHCR_USUARIO` y `GHCR_TOKEN`.
6. Levanta los servicios y espera a que el Core quede sano.

Al terminar, OMEGA queda en http://127.0.0.1:8080. Entrás con el usuario `admin` y la contraseña de `docker/secretos/admin-password`.

### Contraseña inicial

La contraseña de `docker/secretos/admin-password` es solo de alta. OMEGA obliga a cambiarla en el primer ingreso del `admin` y, hasta entonces, rechaza cualquier otra operación. Una vez cambiada, ese archivo ya no es la contraseña vigente y no debería quedar en disco: rotalo o borralo.

- Rotar: sobrescribilo con un valor aleatorio nuevo, por ejemplo `LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24 > docker/secretos/admin-password`.
- Borrar: Compose monta el archivo como secreto, así que antes hay que quitar el secreto `admin-password` de `docker/compose.yaml`. Sin archivo, un volumen nuevo arranca sin usuarios y nadie puede ingresar hasta que lo vuelvas a crear.

El Core solo lo lee cuando la base no tiene usuarios.

Opciones: `--puerto N`, `--escucha IP`, `--sin-motores` (no descarga imágenes) y `--no-iniciar`. El instalador se puede volver a ejecutar sin riesgo. Así se actualiza después de un `git pull`.

## Operación

```bash
docker/omega.sh estado          # servicios y salud
docker/omega.sh logs worker     # seguir el log de un servicio
docker/omega.sh respaldar       # copia consistente en docker/respaldos/
docker/omega.sh verificar ARCH  # comprobar un respaldo
docker/omega.sh restaurar ARCH  # verifica el respaldo y reemplaza los datos
docker/omega.sh actualizar      # reconstruir con el código actual
docker/omega.sh desinstalar     # bajar servicios; --borrar-datos borra también los volúmenes
```

Para cambiar la configuración, editá `docker/.env` y ejecutá `docker/omega.sh reiniciar`.

| Variable | Defecto | Uso |
|---|---|---|
| `OMEGA_ESCUCHA` / `OMEGA_PUERTO` | `127.0.0.1` / `8080` | Dónde se publica la interfaz. |
| `OMEGA_MAX_EVALUACIONES` | `1` | Evaluaciones a la vez (de 1 a 4). |
| `OMEGA_MAX_MOTORES` | `2` | Motores a la vez por evaluación (de 1 a 3). |
| `OMEGA_MOTOR_MEMORIA_MIB` / `OMEGA_MOTOR_CPUS` | `3072` / `2` | Límite de cada contenedor de motor. |
| `OMEGA_CORE_MEMORIA` | `2g` | Límite del Core. |
| `OMEGA_REGISTRY` | vacío (el de OMEGA) | Registro (host y espacio de nombres) de las imágenes de los motores. El registro de OMEGA es `ghcr.io/anicolas1985/omega`; ver [docs/MIGRAR_REGISTRO.md](../docs/MIGRAR_REGISTRO.md). |
| `OMEGA_GITLAB_HOST` | `gitlab.com` | GitLab para importar proyectos. Admite `host:puerto`, nombres sin punto e IPv4. |
| `OMEGA_CA_BUNDLE` | vacío | Ruta dentro del contenedor de un PEM con la CA propia del GitLab o Git. Se suma a las CA del sistema para la API y para git. Ver [INTEGRACIONES_CONFIGURABLES](../docs/INTEGRACIONES_CONFIGURABLES.md). |
| `OMEGA_DESTINOS_INTERNOS` | vacío | Nombres, IP o redes CIDR internos a los que el Core puede salir (p. ej. un DefectDojo en la LAN). Sin esto solo sale a direcciones públicas; metadata de nube siempre bloqueada. |
| `OMEGA_SOCKET_TIMEOUT` | `60` | Segundos sin actividad en el socket antes de cortar (por operación; no limita la duración de una subida). |
| `OMEGA_DOCKER_SOCKET` | `/var/run/docker.sock` | Socket de Docker. En Docker sin root suele ser `$XDG_RUNTIME_DIR/docker.sock`. |

El peor caso de memoria de los motores es `OMEGA_MAX_EVALUACIONES × OMEGA_MAX_MOTORES × OMEGA_MOTOR_MEMORIA_MIB`. Con los valores por defecto son 6 GiB.

Los tokens de DefectDojo y de Git se cargan desde **Ajustes**, igual que en Kubernetes. En este modo se guardan como archivos `0600` dentro del volumen `omega-datos`, en `secretos/`, y se aplican al instante. El respaldo no los incluye.

## Cómo funciona

```
navegador ──► core :8080 ──(red frontal)──► internet (GitLab, DefectDojo)
                 │  ▲
         SQLite  │  │ red transferencia (interna, sin salida)
      omega-datos│  │
                 ▼  │
              worker ──(red control, interna)──► docker-proxy ──► /var/run/docker.sock
              worker ──(red worker-core, interna)──► core :8080   (pide las pruebas curl de la evaluación)
                 │
                 └─ crea por cada motor:  prepare ─► scan (sin red) ─► collect
                                          en subcarpetas del volumen omega-exec
```

- **Core**: interfaz y API. No tiene acceso a Docker.
- **Worker**: toma evaluaciones de la base y por cada motor ejecuta tres contenedores, con el mismo flujo que los Jobs de Kubernetes. `prepare` baja el código del Core, `scan` corre la herramienta y `collect` entrega el resultado. La traducción está en `omega/ejecutor_docker.py`.
- **docker-proxy**: el único servicio con el socket de Docker. Solo deja pasar la API de contenedores, además de ping y versión. Bloquea exec, imágenes, volúmenes, redes y build.

Cada contenedor de motor corre así:

- Usuario 10001, sin capacidades, con `no-new-privileges` y la raíz de solo lectura.
- `/tmp` en un tmpfs de 512 MiB y límites de memoria, CPU y procesos.
- El `scan` corre con `--network none` y solo ve su `repo` (solo lectura) y su carpeta de salida.
- `prepare` y `collect` solo llegan al Core por una red interna sin salida a internet.
- El Worker valida cada contenedor antes de crearlo y rechaza imágenes no habilitadas, montajes del host, privilegios o redes no previstas.

## Diferencias con Kubernetes

- **DAST no está disponible.** Su etapa de dependencias necesita salida filtrada a registros de paquetes, que este modo no tiene.
- **No hay cuota de disco por motor.** Un ZIP puede ocupar hasta 2 GiB descomprimido por motor. Vigilá el espacio del disco de Docker.
- **El aislamiento depende del Worker.** En Kubernetes una política de admisión del clúster revisa cada Job. Acá esa validación la hace el Worker antes de crear cada contenedor. Quien controle el Worker o el proxy controla Docker y, por lo tanto, la máquina. No expongas esos servicios ni agregues otros a la red `control`.
- **No hay SSO configurado.** Entra ID no viene configurado en este modo. Se usa el administrador local.

## Acceso desde la red

Por defecto OMEGA solo escucha en `127.0.0.1`. La sesión usa una cookie sin `Secure`, así que no la publiques en la red sin HTTPS. Para acceder desde otras máquinas:

1. Poné un proxy con TLS delante, por ejemplo Caddy o nginx, apuntando a `127.0.0.1:8080`.
2. En `docker/.env` definí `OMEGA_PERFIL=production`, `OMEGA_COOKIE_SEGURA=1` y `OMEGA_HOST_PUBLICO=<tu dominio>`.
3. En `docker/.env` declarás también `OMEGA_PROXIES_CONFIABLES=<IP del proxy>` (IP o redes CIDR separadas por comas). Sin eso, el límite de login por IP ve a todos los clientes como uno solo. Con acceso solo desde `127.0.0.1` se puede dejar vacía.
4. Ejecutá `docker/omega.sh reiniciar`.

## Seguridad y registros

Los eventos de seguridad (ingresos fallidos, bloqueos, MFA, cambios de usuarios, accesos denegados) salen como líneas JSON en el log del Core: `docker/omega.sh logs core`. Los formatos y las alertas sugeridas están en [docs/seguridad/alertas-siem.md](../docs/seguridad/alertas-siem.md). El mapeo a estándares está en [docs/seguridad](../docs/seguridad/README.md).

## Problemas frecuentes

| Síntoma | Causa y solución |
|---|---|
| `Docker ... ofrece la API 1.4x` | Docker es anterior a la versión 26. Actualizá Docker Engine o Docker Desktop. |
| Un motor falla con `ImagenAusente` en el log del Worker | Falta la imagen. Ejecutá de nuevo `docker/instalar.sh`. |
| `Sin memoria: superó el límite del contenedor` | Subí `OMEGA_MOTOR_MEMORIA_MIB` o bajá `OMEGA_MAX_MOTORES`. |
| Nadie puede iniciar sesión | El admin se crea solo si la base está vacía. Revisá `docker/omega.sh logs core`. |
| Quedaron contenedores `omega-*` después de un corte | Ejecutá `docker/omega.sh limpiar`. El Worker también los limpia cada 5 minutos. |
