#!/usr/bin/env python3
"""Emite solo un Secret JSON por stdout; usuario y token se leen de la terminal."""
import base64
import getpass
import json
import sys


def preguntar_usuario(texto: str) -> str:
    sys.stderr.write(texto)
    sys.stderr.flush()
    return sys.stdin.readline().strip() or "anicolas1985"


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("git", "ghcr"):
        sys.stderr.write("Uso: emitir-secreto.py git|ghcr\n")
        return 2
    if not sys.stdin.isatty():
        sys.stderr.write("ERROR: ejecutá este configurador en una terminal interactiva.\n")
        return 2
    kind = sys.argv[1]
    if kind == "git":
        usuario = preguntar_usuario("Usuario GitHub para repo omega [anicolas1985]: ")
        token = getpass.getpass("Token Git (Contents: Read): ")
        if not token:
            sys.stderr.write("ERROR: token Git vacío.\n")
            return 2
        secret = {
            "apiVersion": "v1", "kind": "Secret",
            "metadata": {
                "name": "omega-repositorio-privado", "namespace": "argocd",
                "labels": {"argocd.argoproj.io/secret-type": "repository"},
            },
            "type": "Opaque",
            "stringData": {
                "type": "git", "url": "https://github.com/anicolas1985/omega.git",
                "username": usuario, "password": token,
            },
        }
    else:
        usuario = preguntar_usuario("Usuario GitHub para GHCR [anicolas1985]: ")
        token = getpass.getpass("Token GHCR (read:packages): ")
        if not token:
            sys.stderr.write("ERROR: token GHCR vacío.\n")
            return 2
        auth = base64.b64encode(f"{usuario}:{token}".encode()).decode()
        secret = {
            "apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": "omega-ghcr", "namespace": "omega-poc"},
            "type": "kubernetes.io/dockerconfigjson",
            "stringData": {
                ".dockerconfigjson": json.dumps({"auths": {"ghcr.io": {"auth": auth}}}),
            },
        }
    sys.stdout.write(json.dumps(secret, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
