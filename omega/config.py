"""Configuración de OMEGA: todas las variables de entorno propias se leen acá.

Cada módulo toma de aquí su valor (`data.ROOT`, `auth.BOOTSTRAP_FILE`, …) y lo conserva como atributo
propio, así las pruebas pueden reemplazarlo. `arrancar()` se llama al iniciar el Core y el Worker:
detiene el proceso con un mensaje claro si un valor no tiene el formato esperado y deja en el log la
configuración efectiva, sin secretos. Las variables `KUBERNETES_*` las inyecta Kubernetes y se leen
en `kube.py`.
"""
from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path


def _entero(nombre: str, defecto: int) -> int | None:
    """Valor entero de la variable, el defecto si no está, o None si no es un entero."""
    texto = os.getenv(nombre)
    if texto is None or texto == "":
        return defecto
    return int(texto) if texto.strip().isdecimal() else None


DATA = Path(os.getenv("OMEGA_DATA") or "/datos")
IMAGE = os.getenv("OMEGA_IMAGE", "")
# Registro OCI (host y namespace) de las imágenes propias de OMEGA, siempre por digest.
# Los despliegues deben sustituir este valor de ejemplo por el registro privado del servidor anfitrión.
DEFAULT_REGISTRY = "omega-registry.invalid/omega"
REGISTRY = os.getenv("OMEGA_REGISTRY") or DEFAULT_REGISTRY
_FORMATO_REGISTRY = re.compile(
    r"(?=.{3,200}\Z)[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?(/[a-z0-9]+([._-][a-z0-9]+)*)+")


def registro_imagen(image: str) -> str:
    """Reubica imágenes propias fijadas por digest al registro de esta instalación."""
    if image.startswith(DEFAULT_REGISTRY + "/"):
        return REGISTRY + image[len(DEFAULT_REGISTRY):]
    return image
PORT = _entero("OMEGA_PORT", 8080)
RELEASE = os.getenv("OMEGA_RELEASE", "development")
GITLAB_HOST = os.getenv("OMEGA_GITLAB_HOST", "gitlab.com").lower()
# Servidor Git genérico (spec v1 §2A, source_type git): vacío = deshabilitado. Se clona por HTTPS con un alias de la bóveda.
GIT_HOST = os.getenv("OMEGA_GIT_HOST", "").lower()
PUBLIC_HOST = os.getenv("OMEGA_PUBLIC_HOST", "").lower()
# CA propia (PEM) para los servidores Git con certificado privado. Se suma a las CA del sistema, tanto en la API
# de los proveedores como en el git que clona. Vacío: solo el almacén del sistema. Nunca desactiva la verificación TLS.
CA_BUNDLE = os.getenv("OMEGA_CA_BUNDLE", "")
STORAGE_CLASS = os.getenv("OMEGA_STORAGE_CLASS", "local-path")
PROFILE = os.getenv("OMEGA_PROFILE", "local")
# Entorno de despliegue ("prod" o "desa"): "desa" marca la interfaz como OMEGA DESA.
ENTORNO = os.getenv("OMEGA_ENTORNO", "prod")
# Ruta pública opcional de la consola (overlay corporativo que comparte host). Prod y desa no lo usan: se sirven en la raíz.
# Vacío: OMEGA se sirve en la raíz. Las rutas sin prefijo siguen respondiendo (Jobs internos, CI y enlaces viejos).
PREFIJO = os.getenv("OMEGA_PREFIJO", "").rstrip("/")
# Zona IANA de las fechas de los informes.
ZONA_HORARIA = os.getenv("OMEGA_ZONA_HORARIA", "America/Argentina/Buenos_Aires")
# Promoción desa → main desde Administración (spec v1 §1 y §2B): repositorio GitOps en GitHub y alias de la bóveda
# con un token que pueda leer y abrir PR (contents: read, pull-requests: write). Alias vacío = sin promoción en la consola.
# El repositorio va acá y no en el deployment: el overlay corporativo no debe llevar el dueño (test_registro.Overlay).
PROMOCION_REPO = os.getenv("OMEGA_PROMOCION_REPO", "anicolas1985/omega")
PROMOCION_ALIAS = os.getenv("OMEGA_PROMOCION_ALIAS", "")
COOKIE_SECURE = os.getenv("OMEGA_COOKIE_SECURE", "1" if PROFILE == "production" else "0") == "1"
# Perfil de reglas de la organización (ver docs/seguridad/perfil-organizacion.md). Vacío: sin perfil.
REGLAS_ORG = Path(os.environ["OMEGA_REGLAS_ORG"]) if os.getenv("OMEGA_REGLAS_ORG") else None
# Modo ruidoso de taint con parámetros de métodos públicos como fuentes. Apagado salvo "1".
TAINT_RUIDOSO = os.getenv("OMEGA_TAINT_RUIDOSO", "0") == "1"
# Política de licencias: prefijos SPDX prohibidos, separados por comas (vacío: sin prohibiciones).
LICENCIAS_PROHIBIDAS = tuple(t.strip().upper() for t in os.getenv(
    "OMEGA_LICENCIAS_PROHIBIDAS", "AGPL,GPL,SSPL,BUSL,CC-BY-NC").split(",") if t.strip())
INTELIGENCIA_FONDO = os.getenv("OMEGA_INTELIGENCIA_FONDO", "1") == "1"
# Minutos sin actividad tras los cuales se cierra la sesión (15 a 30 recomendados; se admite de 5 a 480).
INACTIVIDAD_MINUTOS = _entero("OMEGA_INACTIVIDAD_MINUTOS", 30)


def _proxies_confiables() -> tuple[tuple, list[str]]:
    """Redes de los proxies cuyo X-Forwarded-For se acepta, más los valores que no son IP ni red."""
    redes, invalidos = [], []
    for texto in (os.getenv("OMEGA_PROXIES_CONFIABLES") or "").split(","):
        texto = texto.strip()
        if not texto:
            continue
        try:
            redes.append(ipaddress.ip_network(texto, strict=False))
        except ValueError:
            invalidos.append(texto)
    return tuple(redes), invalidos


def _es_ip_o_red(texto: str) -> bool:
    try:
        ipaddress.ip_network(texto, strict=False)
        return True
    except ValueError:
        return False


# Sin configuración explícita no se confía en X-Forwarded-For: la IP del cliente es la del socket.
PROXIES_CONFIABLES, _PROXIES_INVALIDOS = _proxies_confiables()
# Segundos sin actividad en el socket (por operación de lectura o escritura, no por pedido completo).
# Una subida larga que sigue enviando bytes no se corta; un cliente colgado libera el hilo.
SOCKET_TIMEOUT = _entero("OMEGA_SOCKET_TIMEOUT", 60)
# Destinos salientes internos permitidos de forma explícita (nombres, IP o redes CIDR separados por comas),
# p. ej. el DefectDojo del clúster. Sin esta lista, OMEGA solo sale hacia direcciones públicas.
DESTINOS_INTERNOS = tuple(t.strip().lower() for t in (os.getenv("OMEGA_DESTINOS_INTERNOS") or "").split(",")
                          if t.strip())
# Namespaces del despliegue. En producción son los de siempre; el entorno de desarrollo los cambia (*-desa).
NS_SYSTEM = os.getenv("OMEGA_NS_SYSTEM", "omega-system")
NS_EXEC = os.getenv("OMEGA_NS_EXEC", "omega-exec")
DEFAULT_CORE_URL = "http://omega-core." + NS_SYSTEM + ".svc.cluster.local:8080"
CORE_URL = os.getenv("OMEGA_CORE_URL", DEFAULT_CORE_URL)
BOOTSTRAP_ADMIN_FILE = Path(os.getenv("OMEGA_BOOTSTRAP_ADMIN_FILE", "/run/omega-auth/admin-password"))
OIDC_SECRET_FILE = Path(os.getenv("OMEGA_OIDC_SECRET_FILE", "/run/omega-oidc/client-secret"))
OIDC_MIN_RSA_BITS = _entero("OMEGA_OIDC_MIN_RSA_BITS", 2048)
DEFECTDOJO_TOKEN_FILE = Path(os.getenv("OMEGA_DEFECTDOJO_TOKEN_FILE", "/run/omega-defectdojo/token"))
# El Worker actualiza este archivo en cada vuelta de su ciclo; la sonda de vida lo controla.
WORKER_LATIDO = Path(os.getenv("OMEGA_WORKER_LATIDO", "/tmp/omega-worker-latido"))
WORKER_MAX_EVALUACIONES = _entero("OMEGA_WORKER_MAX_EVALUACIONES", 2)
WORKER_MAX_MOTORES = _entero("OMEGA_WORKER_MAX_MOTORES", 3)
# Dónde corren los motores: Jobs de Kubernetes (por defecto) o contenedores de un Docker local
# (docker-compose.yml). En modo docker los tokens de Ajustes se guardan como archivos en /datos.
EJECUTOR = os.getenv("OMEGA_EJECUTOR", "kubernetes")
# API de Docker: el Worker habla con el proxy del socket, nunca con el socket directo (ver omega/ejecutor_docker.py).
DOCKER_HOST = os.getenv("OMEGA_DOCKER_HOST", "tcp://docker-proxy:2375")
# Volumen compartido donde el Worker arma cada espacio de trabajo; los motores lo montan por subruta.
DOCKER_VOLUMEN = os.getenv("OMEGA_DOCKER_VOLUMEN", "omega-exec")
DOCKER_EXEC_DIR = Path(os.getenv("OMEGA_DOCKER_EXEC_DIR", "/exec"))
# Red interna (sin salida) por la que las etapas prepare y collect hablan con el Core.
DOCKER_RED = os.getenv("OMEGA_DOCKER_RED", "omega-transferencia")
DOCKER_MEMORIA_MIB = _entero("OMEGA_DOCKER_MEMORIA_MIB", 3072)
DOCKER_CPUS = _entero("OMEGA_DOCKER_CPUS", 2)


def patron_imagen(nombre: str = r"[a-z0-9-]+", registry: str | None = None) -> re.Pattern:
    """Imagen propia `<registro>/omega-<nombre>@sha256:<64 hex>`; las de motores conservan el prefijo `omega-v2-`. `nombre` es una expresión regular.

    El prefijo sale de REGISTRY y se escapa entero, de modo que ningún carácter del valor configurado
    actúa como metacarácter. Se usa con fullmatch.
    """
    return re.compile(re.escape(registry or REGISTRY) + "/omega-(?:v2-)?(?:" + nombre + ")@sha256:[0-9a-f]{64}")


def _nombre_dns(host: str) -> bool:
    return (len(host) <= 253
            and all(re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", label)
                    for label in host.split(".")))


def _dominio(host: str) -> bool:
    return _nombre_dns(host) and "." in host and not host.split(".")[-1].isdigit()


def _host_declarado(valor: str) -> bool:
    """host[:puerto] de un servidor que fija el operador: nombre (con o sin punto) o IPv4, sin esquema ni ruta."""
    host, separador, puerto = valor.partition(":")
    if separador and not (puerto.isascii() and puerto.isdigit() and 1 <= int(puerto) <= 65535 and puerto == str(int(puerto))):
        return False
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return _nombre_dns(host) and not host.split(".")[-1].isdigit()


def host_sin_puerto(valor: str) -> str:
    """Nombre o IP de un host declarado, sin el puerto."""
    return valor.partition(":")[0]


def errores(rol: str) -> list[str]:
    """Problemas de configuración para el rol `core` o `worker`. Lista vacía si todo está bien."""
    problemas = []
    if not _FORMATO_REGISTRY.fullmatch(REGISTRY):
        problemas.append("OMEGA_REGISTRY debe ser host y namespace en minúsculas, sin esquema ni barra final, "
                         "por ejemplo registro.servidor:5000/omega")
    if not DATA.is_absolute():
        problemas.append("OMEGA_DATA debe ser una ruta absoluta")
    if EJECUTOR not in ("kubernetes", "docker"):
        problemas.append("OMEGA_EJECUTOR debe ser kubernetes o docker")
    if rol == "worker" and EJECUTOR == "docker":
        if CORE_URL == DEFAULT_CORE_URL:
            problemas.append("En modo docker OMEGA_CORE_URL debe apuntar al servicio del Core, por ejemplo http://core:8080")
        if not re.fullmatch(r"(unix:///[^\s]+|tcp://[a-z0-9.-]+:\d{1,5})", DOCKER_HOST):
            problemas.append("OMEGA_DOCKER_HOST debe ser unix:///ruta o tcp://host:puerto")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", DOCKER_VOLUMEN):
            problemas.append("OMEGA_DOCKER_VOLUMEN debe ser un nombre de volumen de Docker")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", DOCKER_RED) or DOCKER_RED in ("host", "bridge", "none"):
            problemas.append("OMEGA_DOCKER_RED debe ser una red propia de Docker, no host, bridge ni none")
        if not DOCKER_EXEC_DIR.is_absolute():
            problemas.append("OMEGA_DOCKER_EXEC_DIR debe ser una ruta absoluta")
        if DOCKER_MEMORIA_MIB is None or not 512 <= DOCKER_MEMORIA_MIB <= 16384:
            problemas.append("OMEGA_DOCKER_MEMORIA_MIB debe ser un entero entre 512 y 16384")
        if DOCKER_CPUS is None or not 1 <= DOCKER_CPUS <= 16:
            problemas.append("OMEGA_DOCKER_CPUS debe ser un entero entre 1 y 16")
    if rol == "core":
        # Solo el Core clona e importa repositorios: el Worker no lee esta CA.
        if CA_BUNDLE and (not os.path.isabs(CA_BUNDLE) or not os.path.isfile(CA_BUNDLE)
                          or not os.access(CA_BUNDLE, os.R_OK)):
            problemas.append("OMEGA_CA_BUNDLE debe ser la ruta absoluta de un archivo PEM legible")
        if not _host_declarado(GITLAB_HOST) or host_sin_puerto(GITLAB_HOST) in {"github.com", "api.github.com", "codeload.github.com"}:
            problemas.append("OMEGA_GITLAB_HOST debe ser el host de GitLab (nombre o IP, con puerto opcional) sin esquema ni ruta")
        if GIT_HOST and not _host_declarado(GIT_HOST):
            problemas.append("OMEGA_GIT_HOST debe ser un host (nombre o IP, con puerto opcional) sin esquema ni ruta")
        if PUBLIC_HOST and not _dominio(PUBLIC_HOST):
            problemas.append("OMEGA_PUBLIC_HOST debe ser un dominio sin esquema, puerto ni ruta")
        if PROFILE not in ("local", "production"):
            problemas.append("OMEGA_PROFILE debe ser local o production")
        if PROFILE == "production" and not COOKIE_SECURE:
            problemas.append("Producción exige OMEGA_COOKIE_SECURE=1")
        if PREFIJO and not re.fullmatch(r"(/[a-z][a-z0-9-]{0,30}){1,3}", PREFIJO):
            problemas.append("OMEGA_PREFIJO debe ser una ruta como /omega o /desa/omega")
        if PROMOCION_REPO and not re.fullmatch(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}", PROMOCION_REPO):
            problemas.append("OMEGA_PROMOCION_REPO debe ser dueño/repositorio de GitHub")
        if PORT is None or not 1 <= PORT <= 65535:
            problemas.append("OMEGA_PORT debe ser un puerto entre 1 y 65535")
        if INACTIVIDAD_MINUTOS is None or not 5 <= INACTIVIDAD_MINUTOS <= 480:
            problemas.append("OMEGA_INACTIVIDAD_MINUTOS debe ser un entero entre 5 y 480")
        if SOCKET_TIMEOUT is None or not 5 <= SOCKET_TIMEOUT <= 3600:
            problemas.append("OMEGA_SOCKET_TIMEOUT debe ser un entero de segundos entre 5 y 3600")
        if not all(_dominio(d) or _es_ip_o_red(d) for d in DESTINOS_INTERNOS):
            problemas.append("OMEGA_DESTINOS_INTERNOS debe ser una lista de nombres, IP o redes CIDR separados por comas")
        if _PROXIES_INVALIDOS:
            problemas.append("OMEGA_PROXIES_CONFIABLES debe ser una lista de IP o redes CIDR separadas por comas")
        if OIDC_MIN_RSA_BITS is None or OIDC_MIN_RSA_BITS < 2048:
            problemas.append("OMEGA_OIDC_MIN_RSA_BITS debe ser un entero de al menos 2048")
    if rol == "worker":
        if not _nombre_dns(STORAGE_CLASS):
            problemas.append("OMEGA_STORAGE_CLASS debe identificar una clase de almacenamiento válida")
        if not CORE_URL.startswith(("http://", "https://")):
            problemas.append("OMEGA_CORE_URL debe empezar con http:// o https://")
        if WORKER_MAX_EVALUACIONES is None or not 1 <= WORKER_MAX_EVALUACIONES <= 4:
            problemas.append("OMEGA_WORKER_MAX_EVALUACIONES debe ser un entero entre 1 y 4")
        if WORKER_MAX_MOTORES is None or not 1 <= WORKER_MAX_MOTORES <= 3:
            problemas.append("OMEGA_WORKER_MAX_MOTORES debe ser un entero entre 1 y 3")
    return problemas


def resumen(rol: str) -> str:
    """Configuración efectiva para el log, sin secretos."""
    campos = {"rol": rol, "datos": str(DATA), "version": RELEASE, "ejecutor": EJECUTOR, "registro": REGISTRY}
    if rol == "core":
        campos.update(puerto=PORT, cookie_segura=COOKIE_SECURE, inteligencia_en_fondo=INTELIGENCIA_FONDO,
                      oidc_rsa_min=OIDC_MIN_RSA_BITS, inactividad_min=INACTIVIDAD_MINUTOS,
                      proxies_confiables=len(PROXIES_CONFIABLES), socket_timeout=SOCKET_TIMEOUT,
                      destinos_internos=len(DESTINOS_INTERNOS))
    else:
        campos.update(latido=str(WORKER_LATIDO), evaluaciones_simultaneas=WORKER_MAX_EVALUACIONES,
                      motores_por_evaluacion=WORKER_MAX_MOTORES)
    return " · ".join(f"{k}={v}" for k, v in campos.items())


def avisos(rol: str) -> list[str]:
    """Configuración que no impide arrancar pero conviene corregir."""
    lista = []
    if rol == "core" and os.environ.get("OMEGA_SCHEDULE_GIT_TOKENS"):
        lista.append("OMEGA_SCHEDULE_GIT_TOKENS ya no se usa y se ignora: los tokens de Git van en la bóveda "
                     "de secretos, por alias. Quitá la variable del Deployment.")
    if rol == "core" and PROFILE == "production" and not PROXIES_CONFIABLES:
        lista.append("OMEGA_PROXIES_CONFIABLES está vacía: detrás de un Ingress o proxy, el límite de login por IP "
                     "ve a todos los clientes como uno solo y 20 fallos de cualquiera bloquean el login de todos. "
                     "Declará la red del proxy.")
    return lista


def arrancar(rol: str) -> None:
    problemas = errores(rol)
    if problemas:
        raise SystemExit("OMEGA: configuración inválida: " + "; ".join(problemas))
    for aviso in avisos(rol):
        print("OMEGA config, aviso:", aviso, flush=True)
    print("OMEGA config:", resumen(rol), flush=True)
