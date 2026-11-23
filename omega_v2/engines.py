"""Inventario de motores habilitados por digest, sin flags flotantes."""
from __future__ import annotations

import json
import re
from pathlib import Path

BASE_IMAGES = {
    "cdxgen": "ghcr.io/anicolas1985/omega-v2-cdxgen@sha256:1ed561952ceeffe1657f02dfd1cc2d05826298b3c150333656b7bfa4bafea631",
    "semgrep": "ghcr.io/anicolas1985/omega-v2-semgrep@sha256:11f450048faa0a609d6e0648b60fc4a2879b18aff2bba22546d4bd47a59120e4",
}
TRIVY_PATTERN = re.compile(r"^ghcr\.io/anicolas1985/omega-v2-trivy-offline@sha256:[0-9a-f]{64}$")
LOCK = Path(__file__).with_name("engine_lock.json")


def manifest() -> dict:
    try:
        loaded = json.loads(LOCK.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError, OSError):
        return {}
    if loaded.get("schema") != 1:
        return {}
    return loaded


def enabled_images() -> dict[str, str]:
    result = dict(BASE_IMAGES)
    trivy = manifest().get("trivy")
    if isinstance(trivy, dict):
        image = trivy.get("image")
        if isinstance(image, str) and TRIVY_PATTERN.fullmatch(image):
            result["trivy"] = image
    return result


def enabled_names() -> list[str]:
    return list(enabled_images())
