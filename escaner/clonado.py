"""Clonado de un repo a partir de su URL, para GitHub, GitLab y AWS CodeCommit.

Lo usa el escaneo único de la web. Reglas:
  - solo https, y solo hacia servidores de la lista de permitidos (Ajustes);
  - la URL no puede traer usuario, contraseña, parámetros ni fragmentos;
  - el token viaja en una cabecera que git manda solo al servidor del repo: no queda en la línea de
    comandos, ni en .git/config, ni en los logs (se enmascara cualquier rastro en la salida de git).
"""
from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

PROVEEDORES = {"github": "GitHub", "gitlab": "GitLab", "codecommit": "AWS CodeCommit"}
SERVIDORES_POR_DEFECTO = ("github.com", "gitlab.com", "git-codecommit.*.amazonaws.com")
SEGMENTO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
SERVIDOR_CODECOMMIT = re.compile(r"^git-codecommit\.[a-z0-9-]+\.amazonaws\.com$")
SERVIDOR_VALIDO = re.compile(r"^(\*|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.(\*|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?))+(:\d{1,5})?$")
REF_VALIDA = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
COMMIT_COMPLETO = re.compile(r"^[0-9a-f]{40}$")
MAX_SEGMENTOS_GITLAB = 20
LIMITE_CLONADO = 30 * 60


class ErrorOrigen(ValueError):
    """La URL, el servidor o la referencia no son válidos. El mensaje se muestra tal cual en la web."""


@dataclass(frozen=True)
class Origen:
    proveedor: str
    servidor: str          # host[:puerto], en minúsculas
    ruta: tuple[str, ...]  # segmentos de la ruta, sin .git

    @property
    def url(self) -> str:
        return f"https://{self.servidor}/{'/'.join(self.ruta)}"

    @property
    def url_git(self) -> str:
        """La que usa git: GitHub y GitLab con .git (GitLab redirige si falta); CodeCommit tal cual."""
        return self.url if self.proveedor == "codecommit" else f"{self.url}.git"

    @property
    def nombre(self) -> str:
        """Nombre corto del repo, para el informe."""
        return self.ruta[-1]

    @property
    def descripcion(self) -> str:
        """Cómo se ve en el historial: servidor/ruta."""
        return f"{self.servidor}/{'/'.join(self.ruta)}"


def servidor_valido(patron: str) -> bool:
    return bool(SERVIDOR_VALIDO.match(patron))


def servidor_permitido(servidor: str, permitidos: list[str] | tuple[str, ...]) -> bool:
    """'*' reemplaza exactamente una parte del nombre: git-codecommit.*.amazonaws.com. El puerto tiene que coincidir."""
    host, _, puerto = servidor.partition(":")
    partes = host.split(".")
    for patron in permitidos:
        host_patron, _, puerto_patron = patron.strip().lower().partition(":")
        esperadas = host_patron.split(".")
        if puerto_patron == puerto and len(esperadas) == len(partes) and \
                all(e in ("*", p) for e, p in zip(esperadas, partes)):
            return True
    return False


def interpretar_url(proveedor: str, url: str, permitidos: list[str] | tuple[str, ...]) -> Origen:
    if proveedor not in PROVEEDORES:
        raise ErrorOrigen("Elegí un proveedor: GitHub, GitLab o AWS CodeCommit")
    texto = url.strip()
    if not texto:
        raise ErrorOrigen("Falta la URL del repo")
    if len(texto) > 500:
        raise ErrorOrigen("La URL es demasiado larga")
    partes = urlsplit(texto)
    if partes.scheme != "https":
        raise ErrorOrigen("La URL tiene que empezar con https://")
    if partes.username is not None or partes.password is not None or "@" in partes.netloc:
        raise ErrorOrigen("La URL no puede llevar usuario ni contraseña: cargalos en sus campos")
    if partes.query or partes.fragment:
        raise ErrorOrigen("La URL no puede llevar parámetros (?…) ni fragmentos (#…): usá la dirección del repo")
    try:
        puerto = partes.port
    except ValueError:
        raise ErrorOrigen("El puerto de la URL no es válido") from None
    host = (partes.hostname or "").lower()
    servidor = f"{host}:{puerto}" if puerto else host
    if not host or not servidor_valido(servidor) or "*" in servidor:
        raise ErrorOrigen("El servidor de la URL no es válido")
    if not servidor_permitido(servidor, permitidos):
        raise ErrorOrigen(f"{servidor} no está en la lista de servidores permitidos (se agrega en Ajustes)")

    ruta = partes.path.strip("/")
    if ruta.endswith(".git"):
        ruta = ruta[:-4]
    segmentos = tuple(s for s in ruta.split("/") if s)
    if "-" in segmentos:
        raise ErrorOrigen("Usá la dirección del repo, sin partes como /-/tree/… o /-/blob/…")
    if not segmentos or any(s in (".", "..") or not SEGMENTO.match(s) for s in segmentos):
        raise ErrorOrigen("La ruta del repo no es válida (letras, números, punto, guion y guion bajo)")

    if proveedor == "github":
        if len(segmentos) != 2:
            raise ErrorOrigen("En GitHub la URL es https://servidor/dueño/repo")
    elif proveedor == "gitlab":
        if not 2 <= len(segmentos) <= MAX_SEGMENTOS_GITLAB:
            raise ErrorOrigen("En GitLab la URL es https://servidor/grupo/[subgrupos/]repo")
    else:
        if not SERVIDOR_CODECOMMIT.match(host) or puerto:
            raise ErrorOrigen("En CodeCommit el servidor es git-codecommit.<región>.amazonaws.com")
        if len(segmentos) != 3 or segmentos[:2] != ("v1", "repos"):
            raise ErrorOrigen("En CodeCommit la URL es https://git-codecommit.<región>.amazonaws.com/v1/repos/<repo>")
    return Origen(proveedor, servidor, segmentos)


def validar_ref(ref: str) -> str:
    """Rama, tag o commit completo (40 caracteres). Vacío = rama principal del repo."""
    texto = ref.strip()
    if not texto:
        return ""
    if not REF_VALIDA.match(texto) or ".." in texto or texto.endswith((".lock", "/")) or "//" in texto:
        raise ErrorOrigen("La rama, tag o commit no es válido")
    return texto


def validar_subcarpeta(subcarpeta: str) -> str:
    texto = subcarpeta.strip().strip("/")
    if not texto:
        return ""
    segmentos = texto.split("/")
    if len(segmentos) > 20 or any(s in ("", ".", "..") or not SEGMENTO.match(s) for s in segmentos):
        raise ErrorOrigen("La subcarpeta no es válida (letras, números, punto, guion y guion bajo)")
    return "/".join(segmentos)


def entorno_git(origen: Origen, usuario: str, token: str) -> dict[str, str]:
    """Variables para git: sin preguntas, solo https y, si hay token, la cabecera solo para ese servidor."""
    entorno = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "C.UTF-8", "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    for clave in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
                  "SSL_CERT_FILE", "GIT_SSL_CAINFO"):
        if os.environ.get(clave):
            entorno[clave] = os.environ[clave]
    claves = [("credential.helper", ""), ("core.fsmonitor", "false")]
    if token:
        credencial = base64.b64encode(f"{usuario or 'omega'}:{token}".encode()).decode()
        claves.append((f"http.https://{origen.servidor}/.extraheader", f"Authorization: Basic {credencial}"))
    entorno["GIT_CONFIG_COUNT"] = str(len(claves))
    for i, (clave, valor) in enumerate(claves):
        entorno[f"GIT_CONFIG_KEY_{i}"] = clave
        entorno[f"GIT_CONFIG_VALUE_{i}"] = valor
    return entorno


def enmascarar(texto: str, secretos: list[str]) -> str:
    for secreto in secretos:
        if secreto:
            texto = texto.replace(secreto, "***")
    return texto


def explicar_falla(salida: str, con_token: bool) -> str:
    """Traduce los errores más comunes de git a algo que se entienda en la web."""
    texto = salida.lower()
    if "remote branch" in texto or "couldn't find remote ref" in texto or "not our ref" in texto:
        return "No existe esa rama, tag o commit en el repo"
    if "could not read username" in texto or "authentication failed" in texto or "403" in texto \
            or "401" in texto or "access denied" in texto:
        if con_token:
            return ("El servidor rechazó el usuario o el token: revisá que sean correctos, que no estén vencidos "
                    "y que tengan permiso de lectura sobre ese repo")
        return "El repo pide usuario y token (es privado o no existe): cargalos y volvé a intentar"
    if "not found" in texto or "does not exist" in texto or "no se encontr" in texto:
        return "No se encontró el repo: revisá la URL, o que el token tenga acceso a ese repo"
    if "could not resolve host" in texto or "timed out" in texto or "connection" in texto:
        return "No se pudo conectar con el servidor de Git: revisá la salida a internet o el proxy"
    return "No se pudo clonar el repo"


def clonar(origen: Origen, destino: Path, usuario: str, token: str, ref: str = "", historia: bool = False,
           avisar: Callable[[str], None] = print,
           correr: Callable[..., subprocess.CompletedProcess] = subprocess.run) -> str:
    """Clona en `destino` y devuelve el commit. Lanza ErrorOrigen con la salida de git ya enmascarada."""
    ref = validar_ref(ref)
    entorno = entorno_git(origen, usuario, token)
    secretos = [token, base64.b64encode(f"{usuario or 'omega'}:{token}".encode()).decode() if token else ""]

    def git(*argumentos: str, carpeta: Path | None = None) -> str:
        resultado = correr(["git", *argumentos], cwd=carpeta, env=entorno, capture_output=True, text=True,
                           timeout=LIMITE_CLONADO, check=False)
        salida = enmascarar((resultado.stdout or "") + (resultado.stderr or ""), secretos).strip()
        if resultado.returncode != 0:
            raise ErrorOrigen(f"{explicar_falla(salida, bool(token))} (git {argumentos[0]}: {salida[-400:] or 'sin detalle'})")
        return salida

    if destino.exists():
        shutil.rmtree(destino)
    destino.parent.mkdir(parents=True, exist_ok=True)
    profundidad = [] if historia else ["--depth", "1"]
    avisar(f"Clonando {origen.descripcion}{f' ({ref})' if ref else ''}{' con historial completo' if historia else ''}")
    if COMMIT_COMPLETO.match(ref):
        destino.mkdir()
        git("init", "-q", carpeta=destino)
        git("remote", "add", "origin", origen.url_git, carpeta=destino)
        git("fetch", "-q", *profundidad, "origin", ref, carpeta=destino)
        git("checkout", "-q", "--detach", "FETCH_HEAD", carpeta=destino)
    else:
        rama = ["--branch", ref] if ref else []
        git("clone", "-q", *profundidad, *rama, "--", origen.url_git, str(destino))
    commit = git("rev-parse", "HEAD", carpeta=destino).splitlines()[-1].strip()
    avisar(f"Clonado: commit {commit[:12]}")
    return commit
