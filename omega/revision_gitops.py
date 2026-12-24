"""Revisión observada por Argo CD, independiente de la imagen del Core."""
import re

from . import config
from .kube import Kubernetes


def revision():
    nombre = "omega-desa" if config.ENTORNO == "desa" else "omega-system"
    try:
        app = Kubernetes().request("GET", f"/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/{nombre}", timeout=2)
        status = app.get("status", {})
        sync = status.get("sync", {})
        sha = sync.get("revision", "")
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            return None
        return {"revision": sha, "sync": sync.get("status", "Unknown"),
                "health": status.get("health", {}).get("status", "Unknown")}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
