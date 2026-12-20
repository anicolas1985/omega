"""PR de promoción desa → main (spec v1 §1 y §2B, decisión: solo ver y abrir el PR desde la pestaña Imágenes).

Ajustes sigue guardando en la base; lo que se promueve es la rama desa del repositorio GitOps. El token de GitHub
sale de la bóveda por alias (OMEGA_PROMOCION_ALIAS) y solo vive en memoria durante el pedido.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone

from . import auth, boveda, config, destinos
from .errores import EntradaInvalida

API = "https://api.github.com/repos/"
DESDE, HACIA = "desa", "main"


class SinPromocion(RuntimeError):
    """Falta configurar el repositorio o el alias, o GitHub no respondió: error técnico, nunca «sin PR»."""


def configurada() -> bool:
    return bool(config.PROMOCION_REPO and config.PROMOCION_ALIAS)


def _pedido(metodo: str, ruta: str, cuerpo: dict | None = None, opener=None) -> object:
    if not configurada():
        raise SinPromocion("Configurá OMEGA_PROMOCION_REPO y OMEGA_PROMOCION_ALIAS para ver y abrir PR de promoción")
    try:
        token, _ = boveda.valor(config.PROMOCION_ALIAS)
    except KeyError:
        raise SinPromocion(f"El alias «{config.PROMOCION_ALIAS}» no existe en la bóveda de este entorno") from None
    except boveda.SinBoveda as exc:
        raise SinPromocion(str(exc)) from None
    req = urllib.request.Request(API + config.PROMOCION_REPO + ruta, method=metodo,
                                 data=json.dumps(cuerpo).encode() if cuerpo is not None else None,
                                 headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                                          "User-Agent": "OMEGA", "Content-Type": "application/json"})
    try:
        with (opener or destinos.opener()).open(req, timeout=20) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as exc:
        detalle = exc.read()[:300].decode("utf-8", "replace")
        if exc.code == 422 and "already exists" in detalle:
            return None
        if exc.code == 422 and "No commits between" in detalle:
            raise EntradaInvalida(f"No hay cambios en {DESDE} para promover a {HACIA}") from None
        raise SinPromocion(f"GitHub respondió HTTP {exc.code} a la promoción") from None
    except OSError as exc:
        raise SinPromocion("No se pudo conectar con GitHub: " + type(exc).__name__) from None


def _fila(pr: dict) -> dict:
    return {"number": pr["number"], "title": pr["title"], "url": pr["html_url"], "draft": bool(pr.get("draft")),
            "created": pr["created_at"], "author": (pr.get("user") or {}).get("login", "")}


def listar(opener=None) -> list[dict]:
    """PR abiertos de desa hacia main."""
    dueno = config.PROMOCION_REPO.split("/")[0]
    prs = _pedido("GET", f"/pulls?state=open&base={HACIA}&head={dueno}:{DESDE}&per_page=20", opener=opener) or []
    return [_fila(pr) for pr in prs]


def abrir(actor: str, opener=None) -> dict:
    """Abre el PR desa → main o devuelve el que ya está abierto. No lo fusiona ni activa auto-merge."""
    abiertos = listar(opener)
    if abiertos:
        return {"creado": False, "pr": abiertos[0]}
    hoy = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    pr = _pedido("POST", "/pulls", {"title": f"pass to main {hoy}", "head": DESDE, "base": HACIA,
                                    "body": f"Promoción {DESDE} → {HACIA} abierta desde la consola de OMEGA por {actor}."},
                 opener=opener)
    if pr is None:  # otro lo abrió entre la consulta y el pedido
        abiertos = listar(opener)
        if not abiertos:
            raise EntradaInvalida("GitHub no abrió el PR: no hay cambios de desa para promover a main")
        return {"creado": False, "pr": abiertos[0]}
    auth.audit(actor, "promocion.abrir", config.PROMOCION_REPO, f"PR #{pr['number']} {DESDE} → {HACIA}")
    return {"creado": True, "pr": _fila(pr)}
