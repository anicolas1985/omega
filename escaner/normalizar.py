"""Convierte la salida cruda de cada herramienta en una lista de Hallazgo.

Funciones puras: reciben el JSON ya leído. Nunca copian valores de secretos ni
fragmentos de código (snippet, Match, code_extract): solo regla, archivo y línea.
"""
from __future__ import annotations

import re
from typing import Iterable

from .errores import SalidaIlegible
from .modelo import Hallazgo, normalizar_severidad, recortar, severidad_de_cvss

CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
SEVERIDAD_BEARER = {"critical": "critica", "high": "alta", "medium": "media", "low": "baja", "warning": "info"}
LIMITE_LINEA = 10_000_000
ORDEN_SEV = ("critica", "alta", "media", "baja", "info")


def _objeto(datos: object, herramienta: str) -> dict:
    if not isinstance(datos, dict):
        raise SalidaIlegible(f"{herramienta}: se esperaba un objeto JSON en la raíz")
    return datos


def _lista(valor: object) -> list:
    return valor if isinstance(valor, list) else []


def _dict(valor: object) -> dict:
    return valor if isinstance(valor, dict) else {}


def _texto(valor: object) -> str:
    return valor.strip() if isinstance(valor, str) else ""


def _linea(valor: object) -> int:
    if isinstance(valor, bool) or not isinstance(valor, int) or not 0 <= valor <= LIMITE_LINEA:
        return 0
    return valor


def ruta_relativa(ruta: object, raiz: str) -> str:
    texto = _texto(ruta).removeprefix("file://")
    raiz = raiz.rstrip("/")
    # Checkov escribe la ruta absoluta sin la barra inicial ("datos/trabajo/.../repo/archivo").
    for prefijo in (raiz, raiz.lstrip("/")):
        if prefijo and (texto == prefijo or texto.startswith(prefijo + "/")):
            texto = texto[len(prefijo):]
            break
    return texto.lstrip("/").removeprefix("./")[:500]


def primer_cve(candidatos: Iterable[object]) -> str:
    for candidato in candidatos:
        if isinstance(candidato, str) and CVE.match(candidato):
            return candidato
    return ""


def desde_trivy(datos: object, raiz: str) -> list[Hallazgo]:
    if datos is None:
        return []
    hallazgos = []
    for resultado in _lista(_objeto(datos, "trivy").get("Results")):
        resultado = _dict(resultado)
        objetivo = ruta_relativa(resultado.get("Target"), raiz)
        for vuln in map(_dict, _lista(resultado.get("Vulnerabilities"))):
            identificador = _texto(vuln.get("VulnerabilityID"))
            if not identificador:
                continue
            hallazgos.append(Hallazgo(
                tipo="sca", regla=identificador, titulo=recortar(vuln.get("Title")) or identificador,
                severidad=normalizar_severidad(vuln.get("Severity")), herramientas=("trivy",),
                archivo=ruta_relativa(vuln.get("PkgPath"), raiz) or objetivo, paquete=_texto(vuln.get("PkgName")),
                version=_texto(vuln.get("InstalledVersion")), version_corregida=_texto(vuln.get("FixedVersion")),
                cve=primer_cve([identificador, *_lista(vuln.get("VendorIDs"))]),
            ))
        for secreto in map(_dict, _lista(resultado.get("Secrets"))):
            regla = _texto(secreto.get("RuleID"))
            if not regla:
                continue
            hallazgos.append(Hallazgo(
                tipo="secreto", regla=regla, titulo=recortar(secreto.get("Title")) or regla,
                severidad=normalizar_severidad(secreto.get("Severity")), herramientas=("trivy",),
                archivo=objetivo, linea=_linea(secreto.get("StartLine")),
            ))
        for config in map(_dict, _lista(resultado.get("Misconfigurations"))):
            regla = _texto(config.get("AVDID")) or _texto(config.get("ID"))
            if not regla or _texto(config.get("Status")).upper() not in ("", "FAIL"):
                continue
            hallazgos.append(Hallazgo(
                tipo="config", regla=regla, titulo=recortar(config.get("Title")) or regla,
                severidad=normalizar_severidad(config.get("Severity")), herramientas=("trivy",),
                archivo=objetivo, linea=_linea(_dict(config.get("CauseMetadata")).get("StartLine")),
            ))
    return hallazgos


def desde_grype(datos: object, raiz: str) -> list[Hallazgo]:
    if datos is None:
        return []
    hallazgos = []
    for coincidencia in map(_dict, _lista(_objeto(datos, "grype").get("matches"))):
        vuln = _dict(coincidencia.get("vulnerability"))
        artefacto = _dict(coincidencia.get("artifact"))
        identificador = _texto(vuln.get("id"))
        if not identificador:
            continue
        relacionadas = [_dict(r).get("id") for r in _lista(coincidencia.get("relatedVulnerabilities"))]
        ubicaciones = _lista(artefacto.get("locations"))
        correcciones = _lista(_dict(vuln.get("fix")).get("versions"))
        hallazgos.append(Hallazgo(
            tipo="sca", regla=identificador, titulo=recortar(vuln.get("description")) or identificador,
            severidad=normalizar_severidad(vuln.get("severity")), herramientas=("grype",),
            archivo=ruta_relativa(_dict(ubicaciones[0]).get("path") if ubicaciones else "", raiz),
            paquete=_texto(artefacto.get("name")), version=_texto(artefacto.get("version")),
            version_corregida=_texto(correcciones[0]) if correcciones else "",
            cve=primer_cve([identificador, *relacionadas]),
        ))
    return hallazgos


def _version_corregida_osv(vuln: dict) -> str:
    for afectado in map(_dict, _lista(vuln.get("affected"))):
        for rango in map(_dict, _lista(afectado.get("ranges"))):
            for evento in map(_dict, _lista(rango.get("events"))):
                if _texto(evento.get("fixed")):
                    return _texto(evento.get("fixed"))
    return ""


def _severidad_osv(grupo: dict, vuln: dict) -> str:
    if _texto(grupo.get("max_severity")):
        return severidad_de_cvss(grupo["max_severity"])
    return normalizar_severidad(_dict(vuln.get("database_specific")).get("severity"))


def desde_osv(datos: object, raiz: str) -> list[Hallazgo]:
    """OSV agrupa alias (GHSA, CVE, PYSEC…) de una misma vulnerabilidad: se emite un hallazgo por grupo."""
    if datos is None:
        return []
    hallazgos = []
    for resultado in map(_dict, _lista(_objeto(datos, "osv-scanner").get("results"))):
        archivo = ruta_relativa(_dict(resultado.get("source")).get("path"), raiz)
        for paquete in map(_dict, _lista(resultado.get("packages"))):
            info = _dict(paquete.get("package"))
            vulns = {_texto(v.get("id")): v for v in map(_dict, _lista(paquete.get("vulnerabilities"))) if _texto(v.get("id"))}
            grupos = [_dict(g) for g in _lista(paquete.get("groups"))] or [{"ids": [i]} for i in vulns]
            for grupo in grupos:
                ids = [i for i in _lista(grupo.get("ids")) if isinstance(i, str)]
                if not ids:
                    continue
                vuln = vulns.get(ids[0], {})
                cve = primer_cve([*ids, *_lista(grupo.get("aliases")), *_lista(vuln.get("aliases"))])
                hallazgos.append(Hallazgo(
                    tipo="sca", regla=cve or ids[0], titulo=recortar(vuln.get("summary")) or ids[0],
                    severidad=_severidad_osv(grupo, vuln), herramientas=("osv-scanner",), archivo=archivo,
                    paquete=_texto(info.get("name")), version=_texto(info.get("version")),
                    version_corregida=_version_corregida_osv(vuln), cve=cve,
                ))
    return hallazgos


def _es_secreto(herramienta: str, regla: str) -> bool:
    if herramienta == "checkov":
        return regla.startswith("CKV_SECRET")
    return ".secrets." in regla or regla.startswith("secrets.")


def desde_sarif(datos: object, raiz: str, herramienta: str, tipo: str, confiar_en_nivel: bool = True) -> list[Hallazgo]:
    """confiar_en_nivel=False para Checkov: sin cuenta de su plataforma marca todo como 'error'."""
    if datos is None:
        return []
    hallazgos = []
    for corrida in map(_dict, _lista(_objeto(datos, herramienta).get("runs"))):
        driver = _dict(_dict(corrida.get("tool")).get("driver"))
        reglas = {_texto(r.get("id")): r for r in map(_dict, _lista(driver.get("rules")))}
        for resultado in map(_dict, _lista(corrida.get("results"))):
            regla_id = _texto(resultado.get("ruleId"))
            if not regla_id:
                continue
            regla = _dict(reglas.get(regla_id))
            puntaje = _dict(regla.get("properties")).get("security-severity")
            nivel = _texto(resultado.get("level")) or _texto(_dict(regla.get("defaultConfiguration")).get("level"))
            secreto = _es_secreto(herramienta, regla_id)
            if puntaje is not None:
                severidad = severidad_de_cvss(puntaje)
            elif secreto:
                severidad = "alta"
            elif confiar_en_nivel:
                severidad = normalizar_severidad(nivel or "warning")
            else:
                severidad = "media"
            ubicaciones = _lista(resultado.get("locations"))
            fisica = _dict(_dict(ubicaciones[0]).get("physicalLocation")) if ubicaciones else {}
            titulo = recortar(_dict(resultado.get("message")).get("text")) or recortar(
                _dict(regla.get("shortDescription")).get("text")) or regla_id
            hallazgos.append(Hallazgo(
                tipo="secreto" if secreto else tipo, regla=regla_id, titulo=titulo, severidad=severidad,
                herramientas=(herramienta,),
                archivo=ruta_relativa(_dict(fisica.get("artifactLocation")).get("uri"), raiz),
                linea=_linea(_dict(fisica.get("region")).get("startLine")),
            ))
    return hallazgos


SEVERIDAD_ZIZMOR = {"high": "alta", "medium": "media", "low": "baja", "informational": "info"}
UN_ESCALON_MENOS = {"critica": "alta", "alta": "media", "media": "baja", "baja": "info", "info": "info"}


def desde_zizmor(datos: object, raiz: str) -> list[Hallazgo]:
    """zizmor en SARIF. La severidad sale de sus propiedades (zizmor/severity), no del nivel SARIF; si zizmor dice
    que tiene poca confianza en el hallazgo (zizmor/confidence = Low), baja un escalón."""
    if datos is None:
        return []
    hallazgos = []
    for corrida in map(_dict, _lista(_objeto(datos, "zizmor").get("runs"))):
        for resultado in map(_dict, _lista(corrida.get("results"))):
            regla = _texto(resultado.get("ruleId"))
            if not regla:
                continue
            propiedades = _dict(resultado.get("properties"))
            severidad = SEVERIDAD_ZIZMOR.get(_texto(propiedades.get("zizmor/severity")).lower(), "media")
            if _texto(propiedades.get("zizmor/confidence")).lower() == "low":
                severidad = UN_ESCALON_MENOS[severidad]
            ubicaciones = _lista(resultado.get("locations"))
            fisica = _dict(_dict(ubicaciones[0]).get("physicalLocation")) if ubicaciones else {}
            hallazgos.append(Hallazgo(
                tipo="iac", regla=regla, titulo=recortar(_dict(resultado.get("message")).get("text")) or regla,
                severidad=severidad, herramientas=("zizmor",),
                archivo=ruta_relativa(_dict(fisica.get("artifactLocation")).get("uri"), raiz),
                linea=_linea(_dict(fisica.get("region")).get("startLine")),
            ))
    return hallazgos


SEVERIDAD_GUARDDOG = {"critical": "critica", "high": "alta", "medium": "media", "low": "baja"}


def desde_guarddog(datos: object, raiz: str) -> list[Hallazgo]:
    """GuardDog en JSON. Solo las reglas de amenaza (threat-*): las de capacidad (capability-*) marcan cosas normales
    en cualquier aplicación, como hacer pedidos HTTP o leer archivos. La severidad sale de sus riesgos; sin dato,
    alta. Del código solo se toma el lugar (archivo:línea), nunca el fragmento."""
    if datos is None:
        return []
    datos = _objeto(datos, "guarddog")
    severidades = {}
    for riesgo in map(_dict, _lista(datos.get("risks"))):
        regla = _texto(riesgo.get("threat_rule"))
        severidad = SEVERIDAD_GUARDDOG.get(_texto(riesgo.get("severity")).lower())
        if regla and severidad:
            actual = severidades.get(regla)
            severidades[regla] = severidad if actual is None or ORDEN_SEV.index(severidad) < ORDEN_SEV.index(actual) else actual
    hallazgos = []
    for regla, encontrados in _dict(datos.get("results")).items():
        if not isinstance(regla, str) or not regla.startswith("threat-"):
            continue
        for item in map(_dict, _lista(encontrados)):
            archivo, _, linea = _texto(item.get("location")).rpartition(":")
            if not archivo:
                archivo, linea = _texto(item.get("location")), ""
            hallazgos.append(Hallazgo(
                tipo="sast", regla=f"guarddog/{regla}",
                titulo=recortar(f"Posible código malicioso: {_texto(item.get('message')) or regla}"),
                severidad=severidades.get(regla, "alta"), herramientas=("guarddog",),
                archivo=ruta_relativa(archivo, raiz), linea=int(linea) if linea.isdigit() and int(linea) <= LIMITE_LINEA else 0,
            ))
    return hallazgos


def desde_bearer(datos: object, raiz: str) -> list[Hallazgo]:
    if datos is None:
        return []
    datos = _objeto(datos, "bearer")
    hallazgos = []
    for clave, severidad in SEVERIDAD_BEARER.items():
        for item in map(_dict, _lista(datos.get(clave))):
            regla = _texto(item.get("id"))
            if not regla:
                continue
            hallazgos.append(Hallazgo(
                tipo="privacidad", regla=regla, titulo=recortar(item.get("title")) or regla, severidad=severidad,
                herramientas=("bearer",), archivo=ruta_relativa(item.get("filename") or item.get("full_filename"), raiz),
                linea=_linea(item.get("line_number")),
            ))
    return hallazgos


def rutas_relativas_bom(bom: dict, raiz: str) -> dict:
    """Saca la carpeta de trabajo de las rutas que cdxgen deja en SrcFile y en evidence.occurrences."""
    for componente in bom.get("components") or []:
        if not isinstance(componente, dict):
            continue
        for propiedad in componente.get("properties") or []:
            if isinstance(propiedad, dict) and propiedad.get("name") == "SrcFile":
                propiedad["value"] = ruta_relativa(propiedad.get("value"), raiz)
        evidencia = componente.get("evidence")
        if isinstance(evidencia, dict):
            for ocurrencia in evidencia.get("occurrences") or []:
                if isinstance(ocurrencia, dict) and ocurrencia.get("location"):
                    ocurrencia["location"] = ruta_relativa(ocurrencia["location"], raiz)
    return bom


def separar_sbom_cbom(bom: object) -> tuple[dict, dict]:
    """De la corrida unificada de cdxgen salen el SBOM (sin activos criptográficos) y el CBOM (solo esos)."""
    bom = _objeto(bom, "cdxgen")
    componentes = [_dict(c) for c in _lista(bom.get("components"))]
    cripto = [c for c in componentes if c.get("type") == "cryptographic-asset"]
    refs_cripto = {c.get("bom-ref") for c in cripto}
    dependencias = [_dict(d) for d in _lista(bom.get("dependencies"))]
    sbom = {**bom, "components": [c for c in componentes if c.get("type") != "cryptographic-asset"],
            "dependencies": [d for d in dependencias if d.get("ref") not in refs_cripto]}
    cbom = {**bom, "components": cripto, "dependencies": [d for d in dependencias if d.get("ref") in refs_cripto]}
    return sbom, cbom
