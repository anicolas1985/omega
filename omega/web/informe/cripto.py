"""Lectura de la CBOM (cbom.cdx.json de cdxgen) para mostrarla en pantalla.

Agrupa los activos criptográficos (algoritmos, claves y certificados, protocolos), dice dónde aparece cada uno y
marca lo que es un riesgo: algoritmos débiles y claves privadas guardadas en el repo.
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath

_TRABAJO = re.compile(r"^.*?/omega-[^/]+/repo/")

# (patrón sobre el nombre o la primitiva, motivo). Se buscan en el nombre del algoritmo y en sus propiedades.
DEBILES = (
    (re.compile(r"\bmd[245]\b|\bmd5", re.I), "MD5 está roto: se pueden fabricar colisiones"),
    (re.compile(r"\bsha-?1\b|\bsha1\b(?!\d)", re.I), "SHA-1 está roto para firmas y certificados"),
    (re.compile(r"\b(3des|tripledes|desede|des-?ede3?)\b", re.I), "3DES es lento y quedó obsoleto (bloques de 64 bits)"),
    (re.compile(r"(^|[^a-z0-9])des([^a-z0-9]|$)", re.I), "DES se rompe por fuerza bruta"),
    (re.compile(r"\b(rc4|arcfour|rc2)\b", re.I), "RC4 y RC2 están rotos"),
    (re.compile(r"\becb\b", re.I), "El modo ECB deja ver patrones de los datos cifrados"),
    (re.compile(r"\b(rsa|dsa|dh)[-_ ]?(512|768|1024)\b", re.I), "Clave de menos de 2048 bits"),
    (re.compile(r"nopadding|pkcs1v15|pkcs1-v1_5", re.I), "Relleno inseguro para RSA (usar OAEP o PSS)"),
)
TIPOS = {"algorithm": "Algoritmos", "certificate": "Claves y certificados", "protocol": "Protocolos",
         "related-crypto-material": "Claves y certificados"}
ORDEN_TIPOS = ("Claves y certificados", "Algoritmos", "Protocolos", "Otros")


def _ruta(texto: object) -> str:
    return _TRABAJO.sub("", str(texto or "")).lstrip("/")


def _lugares(componente: dict) -> list[dict]:
    lugares = []
    evidencia = componente.get("evidence") or {}
    for ocurrencia in evidencia.get("occurrences") or [] if isinstance(evidencia, dict) else []:
        if isinstance(ocurrencia, dict) and ocurrencia.get("location"):
            lugares.append({"archivo": _ruta(ocurrencia["location"]), "linea": int(ocurrencia.get("line") or 0)})
    for propiedad in componente.get("properties") or []:
        if isinstance(propiedad, dict) and propiedad.get("name") == "SrcFile" and propiedad.get("value"):
            archivo = _ruta(propiedad["value"])
            if all(l["archivo"] != archivo for l in lugares):
                lugares.append({"archivo": archivo, "linea": 0})
    return lugares


def clase_de_clave(nombre: str, archivo: str) -> tuple[str, str, str]:
    """(qué es, riesgo, motivo) de un archivo de clave o certificado, por su nombre."""
    texto = f"{nombre} {PurePosixPath(archivo).name}".lower()
    if re.search(r"\.pub\b|public|pubkey", texto):
        return "Clave pública", "", ""
    if re.search(r"\.(gpg|asc|kbx)\b|keyring|gpgring|secring|pubring", texto):
        return "Llavero GPG", "alto", "Un llavero GPG en el repo puede tener claves privadas"
    if re.search(r"private|priv|secret|\.key\b|id_(rsa|dsa|ecdsa|ed25519)(\b|$)|\.p12\b|\.pfx\b|\.jks\b|keystore", texto):
        return "Clave privada", "critico", "Una clave privada guardada en el repo: cualquiera con acceso al código la tiene"
    if re.search(r"\.(crt|cer|der)\b|cert", texto):
        return "Certificado", "", ""
    return "Clave o certificado", "medio", "Revisar si es una clave privada"


def resumir(cbom: object) -> dict:
    """Resumen de la CBOM para la web. Acepta cualquier cosa y nunca falla: lo que no entiende lo deja de lado."""
    componentes = cbom.get("components") if isinstance(cbom, dict) else None
    activos = []
    for c in componentes or []:
        if not isinstance(c, dict):
            continue
        cripto = c.get("cryptoProperties") or {}
        tipo_cdx = str(cripto.get("assetType") or "")
        grupo = TIPOS.get(tipo_cdx, "Otros")
        nombre = str(c.get("name") or "")
        lugares = _lugares(c)
        archivo = lugares[0]["archivo"] if lugares else ""
        propiedades = cripto.get("algorithmProperties") or {}
        detalle = " · ".join(str(propiedades[k]) for k in ("primitive", "mode", "padding", "parameterSetIdentifier", "curve")
                             if propiedades.get(k) and propiedades.get(k) != "unknown")
        if grupo == "Claves y certificados":
            que, riesgo, motivo = clase_de_clave(nombre, archivo)
        else:
            que = {"Algoritmos": "Algoritmo", "Protocolos": "Protocolo"}.get(grupo, tipo_cdx or "Otro")
            texto = f"{nombre} {detalle}"
            debil = next((m for patron, m in DEBILES if patron.search(texto)), "")
            riesgo, motivo = ("alto", debil) if debil else ("", "")
        activos.append({"nombre": nombre, "grupo": grupo, "que": que, "detalle": detalle, "oid": str(cripto.get("oid") or ""),
                        "lugares": lugares, "archivo": archivo, "riesgo": riesgo, "motivo": motivo})
    orden_riesgo = {"critico": 0, "alto": 1, "medio": 2, "": 3}
    activos.sort(key=lambda a: (orden_riesgo[a["riesgo"]], a["grupo"], a["nombre"].lower()))
    grupos = [{"nombre": g, "activos": [a for a in activos if a["grupo"] == g]} for g in ORDEN_TIPOS]
    return {
        "total": len(activos),
        "privadas": sum(1 for a in activos if a["que"] == "Clave privada"),
        "debiles": sum(1 for a in activos if a["grupo"] == "Algoritmos" and a["riesgo"]),
        "con_riesgo": sum(1 for a in activos if a["riesgo"]),
        "grupos": [g for g in grupos if g["activos"]],
    }
