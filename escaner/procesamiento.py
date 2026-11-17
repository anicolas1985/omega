"""De las salidas crudas de un escaneo a los artefactos: hallazgos.json, informes, DefectDojo y diagramas.

Se puede volver a correr sobre un escaneo ya hecho (informe.py) sin repetir las herramientas.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime
from pathlib import Path

from . import __version__, normalizar
from .archivos import (ahora_utc, escaneo_anterior, escribir_json, escribir_texto, leer_json, leer_ultimo)
from .bases import avisos_bases
from .carriles import SALIDAS
from .config import Instalacion
from .consolidado import EscaneoRepo, filas_por_producto, producto_de, validar_productos
from .dedupe import deduplicar, huella
from .defectdojo import coleccion_postman, documento_dd, entorno_postman, variables_importacion
from .deteccion import deteccion_desde_dict
from .diagramas import (cargar_mermaid, diagrama_arquitectura, diagrama_dependencias, diagrama_endpoints,
                        diagrama_flujo_datos, render_diagramas)
from .endpoints import endpoint_desde_dict
from .errores import ArchivoDemasiadoGrande, ErrorConfiguracion, SalidaIlegible
from . import analisis, contrato, datos_sensibles, estructura, colecciones
from .informe_html import render_consolidado
from .inteligencia import obtener_inteligencia
from .modelo import Hallazgo, ResultadoCarril, hallazgo_a_dict, hallazgo_desde_dict, resultado_desde_dict
from .priorizacion import contar_por_prioridad, marcar_nuevos, nivel_riesgo, priorizar

def normalizar_presidio(datos: object, raiz: str) -> list[Hallazgo]:
    """Presencia probable de PII, nunca exposición confirmada. No incluir valores."""
    if not isinstance(datos, dict) or not isinstance(datos.get("resultados"), list):
        raise SalidaIlegible("Presidio: esquema de salida inválido")
    permitidas = {"EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "AR_CUIT", "AR_CBU", "AR_DNI"}
    hallazgos: list[Hallazgo] = []
    for item in datos["resultados"][:5000]:
        if not isinstance(item, dict) or item.get("entidad") not in permitidas:
            continue
        archivo, linea = item.get("archivo"), item.get("linea")
        if not isinstance(archivo, str) or not archivo or len(archivo) > 1000:
            continue
        p = Path(archivo.replace("\\", "/"))
        if p.is_absolute() or ".." in p.parts or ":" in archivo or "\x00" in archivo:
            continue
        if not isinstance(linea, int) or isinstance(linea, bool) or not 1 <= linea <= 1_000_000:
            continue
        entidad = item["entidad"]
        hallazgos.append(Hallazgo(
            tipo="datos", regla=f"PRESIDIO_{entidad}",
            titulo=f"Posible dato personal: {entidad}",
            severidad="info", herramientas=("presidio",), archivo=archivo, linea=linea))
    return hallazgos


NORMALIZADORES = {
    "trivy-sca": normalizar.desde_trivy,
    "trivy-fs": normalizar.desde_trivy,
    "grype": normalizar.desde_grype,
    "osv": normalizar.desde_osv,
    "checkov": lambda datos, raiz: normalizar.desde_sarif(datos, raiz, "checkov", "iac", confiar_en_nivel=False),
    "semgrep": lambda datos, raiz: normalizar.desde_sarif(datos, raiz, "semgrep", "sast"),
    "semgrep-datos": lambda datos, raiz: normalizar.desde_sarif(datos, raiz, "semgrep", "datos"),
    "presidio-pii": normalizar_presidio,
    # Carga diferida: Privado se ejecuta fuera del servicio y NO accede a Docker.
    "privado-oss": lambda datos, raiz: __import__("escaner.privado_bridge", fromlist=["normalizar"]).normalizar(datos, raiz),
    "bearer": normalizar.desde_bearer,
    "zizmor": normalizar.desde_zizmor,
    "guarddog": normalizar.desde_guarddog,
}
ERRORES_LECTURA = (SalidaIlegible, ArchivoDemasiadoGrande)


@dataclass(frozen=True)
class OpcionesProceso:
    sin_kev: bool = False
    dd_severidad_por_prioridad: bool = False
    generar_informe: bool = True
    generar_diagramas: bool = True


@dataclass(frozen=True)
class ResumenProceso:
    conteo: dict[str, int]
    total: int
    nivel: str
    incompleta: bool
    avisos: tuple[str, ...]


def _leer_obligatorio(ruta: Path) -> object:
    if not ruta.is_file():
        raise ErrorConfiguracion(f"falta {ruta.name} en {ruta.parent}: ¿es la carpeta de un escaneo?")
    return leer_json(ruta)


def leer_carriles(dir_escaneo: Path) -> list[ResultadoCarril]:
    datos = _leer_obligatorio(dir_escaneo / "resumen.json")
    if not isinstance(datos, dict) or not isinstance(datos.get("carriles"), list):
        raise SalidaIlegible("resumen.json no tiene la lista de carriles")
    return [resultado_desde_dict(c) for c in datos["carriles"]]


def leer_metadata(dir_escaneo: Path) -> dict:
    datos = _leer_obligatorio(dir_escaneo / "metadata.json")
    if not isinstance(datos, dict):
        raise SalidaIlegible("metadata.json debe ser un objeto")
    return datos


def leer_hallazgos(ruta: Path) -> list[Hallazgo]:
    datos = leer_json(ruta)
    if not isinstance(datos, dict) or not isinstance(datos.get("hallazgos"), list):
        raise SalidaIlegible(f"{ruta} no tiene la lista de hallazgos")
    # Los títulos de secretos se tapan también al leer: los guardados antes de 1.5.0 pueden traer el valor.
    return [_titulo_tapado(hallazgo_desde_dict(h)) for h in datos["hallazgos"]]


def _titulo_tapado(h: Hallazgo) -> Hallazgo:
    titulo = estructura.tapar_titulo(h.titulo, h.tipo, h.regla)
    return h if titulo == h.titulo else replace(h, titulo=titulo)


def cargar_productos(base: Path | None) -> dict:
    ruta = base / "productos.json" if base else None
    if ruta is None or not ruta.is_file():
        return {}
    try:
        return validar_productos(leer_json(ruta, 5 * 1024 * 1024))
    except ValueError as error:
        raise ErrorConfiguracion(f"productos.json inválido: {error}") from None


def recolectar(dir_escaneo: Path, carriles: list[ResultadoCarril], raiz: str) -> tuple[list[Hallazgo], list[ResultadoCarril]]:
    """Normaliza cada salida. Una salida ilegible convierte su carril en fallo, sin frenar al resto."""
    hallazgos: list[Hallazgo] = []
    actualizados = []
    for carril in carriles:
        normalizador = NORMALIZADORES.get(carril.nombre)
        ruta = dir_escaneo / SALIDAS.get(carril.nombre, "")
        if normalizador is None or carril.estado not in ("ok", "parcial") or not ruta.is_file():
            actualizados.append(carril)
            continue
        try:
            datos = leer_json(ruta)
            hallazgos.extend(_titulo_tapado(h) for h in normalizador(datos, raiz))
            if carril.nombre == "presidio-pii" and isinstance(datos, dict) and datos.get("truncado"):
                actualizados.append(replace(carril, estado="parcial",
                                            motivo="archivos o coincidencias fuera de los límites PII"))
            else:
                actualizados.append(carril)
        except ERRORES_LECTURA as error:
            actualizados.append(replace(carril, estado="fallo", motivo=f"salida ilegible: {error}"))
    return hallazgos, actualizados


def huellas_del_anterior(dir_escaneo: Path) -> set[str] | None:
    anterior = escaneo_anterior(dir_escaneo)
    if anterior is None or not (anterior / "hallazgos.json").is_file():
        return None
    try:
        return {huella(h) for h in leer_hallazgos(anterior / "hallazgos.json")}
    except ERRORES_LECTURA + (ValueError,):
        return None


def _base_informes(dir_escaneo: Path, versionado: bool) -> Path | None:
    return dir_escaneo.parent.parent if versionado else None


def _cargar_opcional(ruta: Path) -> object:
    if not ruta.is_file():
        return None
    try:
        return leer_json(ruta)
    except ERRORES_LECTURA:
        return None


def escribir_paquete_dd(dir_escaneo: Path, hallazgos: list[Hallazgo], producto: str, repo: str, meta: dict,
                        incompleta: bool, por_prioridad: bool, momento: datetime) -> None:
    destino = dir_escaneo / "defectdojo"
    commit, rama = meta.get("commit", ""), meta.get("rama", "")
    # Si algún carril falló, no se cierran hallazgos viejos: no se pudo revisar si siguen ahí.
    cerrar = not incompleta
    escribir_json(destino / "hallazgos_dd.json", documento_dd(hallazgos, por_prioridad))
    escribir_texto(destino / "importar.env", variables_importacion(producto, repo, commit, rama, cerrar, momento))
    escribir_json(destino / "DefectDojo.postman_collection.json", coleccion_postman(repo))
    escribir_json(destino / "DefectDojo.postman_environment.json",
                  entorno_postman(producto, repo, commit, rama, cerrar, momento))


def generar_diagramas(dir_escaneo: Path, inst: Instalacion, hallazgos: list[Hallazgo] | None = None) -> Path:
    meta = leer_metadata(dir_escaneo)
    if hallazgos is None:
        hallazgos = leer_hallazgos(dir_escaneo / "hallazgos.json")
    deteccion = deteccion_desde_dict(_leer_obligatorio(dir_escaneo / "detected.json"))
    endpoints_crudos = _cargar_opcional(dir_escaneo / "extra" / "endpoints.json") or []
    endpoints = [endpoint_desde_dict(e) for e in endpoints_crudos if isinstance(e, dict)]
    sbom = _cargar_opcional(dir_escaneo / SALIDAS["cdxgen-sbom"])
    dataflow = _cargar_opcional(dir_escaneo / SALIDAS["bearer-dataflow"])
    diagramas = [
        diagrama_arquitectura(deteccion, hallazgos, sbom, endpoints, dataflow),
        diagrama_flujo_datos(dataflow, hallazgos),
        diagrama_dependencias(sbom, hallazgos),
        diagrama_endpoints(endpoints, hallazgos),
    ]
    destino = dir_escaneo / "diagramas.html"
    escribir_texto(destino, render_diagramas(meta.get("repo", dir_escaneo.parent.name), diagramas, cargar_mermaid(inst.mermaid)))
    return destino


def generar_contrato_y_datos(dir_escaneo: Path, repo: str, commit: str, hallazgos: list[Hallazgo]) -> None:
    """openapi.json + contrato.json (para ARGUS y la web) y datos_sensibles.json (para la web)."""
    endpoints_crudos = _cargar_opcional(dir_escaneo / "extra" / "endpoints.json") or []
    endpoints = [endpoint_desde_dict(e) for e in endpoints_crudos if isinstance(e, dict)]
    estructura_leida = _cargar_opcional(dir_escaneo / "extra" / "estructura.json") or {}
    documento, resumen = contrato.construir(repo, commit, endpoints, hallazgos,
                                            estructura_leida.get("campos") if isinstance(estructura_leida, dict) else None)
    if endpoints:
        escribir_json(dir_escaneo / "openapi.json", documento)
    escribir_json(dir_escaneo / "contrato.json", resumen)
    dataflow = _cargar_opcional(dir_escaneo / SALIDAS["bearer-dataflow"])
    escribir_json(dir_escaneo / "datos_sensibles.json", datos_sensibles.resumir(hallazgos, dataflow))


def generar_analisis(dir_escaneo: Path, hallazgos: list[Hallazgo] | None = None) -> dict:
    """analisis.json: el modelo de las vistas de diagramas de la web. Sirve también para escaneos viejos."""
    if hallazgos is None:
        hallazgos = leer_hallazgos(dir_escaneo / "hallazgos.json")
    endpoints_crudos = _cargar_opcional(dir_escaneo / "extra" / "endpoints.json") or []
    modelo = analisis.construir(
        hallazgos, [endpoint_desde_dict(e) for e in endpoints_crudos if isinstance(e, dict)],
        _cargar_opcional(dir_escaneo / "extra" / "estructura.json"),
        _cargar_opcional(dir_escaneo / SALIDAS["bearer-dataflow"]),
        _cargar_opcional(dir_escaneo / SALIDAS["cdxgen-sbom"]),
        _cargar_opcional(dir_escaneo / "extra" / "fragmentos.json"))
    escribir_json(dir_escaneo / "analisis.json", modelo)
    return modelo


def procesar_escaneo(dir_escaneo: Path, opciones: OpcionesProceso, inst: Instalacion, versionado: bool,
                     fuente: Path | None = None) -> ResumenProceso:
    meta = leer_metadata(dir_escaneo)
    repo = str(meta.get("repo") or dir_escaneo.parent.name)
    momento = ahora_utc()

    crudos, carriles = recolectar(dir_escaneo, leer_carriles(dir_escaneo), str(meta.get("raiz_copia", "")))
    unicos = deduplicar(crudos)
    intel = obtener_inteligencia((h.cve for h in unicos if h.cve), inst.cache / "inteligencia", opciones.sin_kev)
    hallazgos = marcar_nuevos(priorizar(unicos, intel.kev, intel.epss), huellas_del_anterior(dir_escaneo))
    incompleta = any(not c.completo for c in carriles)

    avisos = [*intel.avisos, *avisos_bases(meta.get("bases") or {}, momento), *meta.get("avisos_escaneo", [])]
    producto = producto_de(repo, cargar_productos(_base_informes(dir_escaneo, versionado))).nombre
    meta.update(fuente_kev=intel.fuente_kev, fuente_epss=intel.fuente_epss, avisos=avisos, procesado=momento.isoformat(),
                producto=producto)

    escribir_json(dir_escaneo / "hallazgos.json", {
        "version_escaner": __version__, "generado": momento.isoformat(),
        "hallazgos": [{**hallazgo_a_dict(h), "huella": huella(h)} for h in hallazgos],
    })
    escribir_json(dir_escaneo / "resumen.json", {"carriles": [asdict(c) for c in carriles]})
    escribir_json(dir_escaneo / "metadata.json", meta)
    escribir_paquete_dd(dir_escaneo, hallazgos, producto, repo, meta, incompleta, opciones.dd_severidad_por_prioridad, momento)

    if fuente is not None and fuente.is_dir():
        escribir_json(dir_escaneo / "extra" / "fragmentos.json", estructura.fragmentos(fuente, hallazgos))
    generar_contrato_y_datos(dir_escaneo, repo, str(meta.get("commit") or ""), hallazgos)
    generar_analisis(dir_escaneo, hallazgos)
    if opciones.generar_diagramas:
        generar_diagramas(dir_escaneo, inst, hallazgos)
    if opciones.generar_informe:  # último: usa todo lo que se escribió arriba en la carpeta del escaneo
        from .informe_completo import armar
        escribir_texto(dir_escaneo / "informe.html", armar(dir_escaneo, producto))

    return ResumenProceso(contar_por_prioridad(hallazgos), len(hallazgos), nivel_riesgo(hallazgos), incompleta, tuple(avisos))


def _cargar_escaneo_repo(dir_repo: Path) -> EscaneoRepo | None:
    ultimo = leer_ultimo(dir_repo)
    if ultimo is None:
        return None
    hallazgos = leer_hallazgos(ultimo / "hallazgos.json")
    carriles = leer_carriles(ultimo)
    meta = leer_metadata(ultimo)
    anterior = escaneo_anterior(ultimo)
    total_anterior = None
    if anterior is not None and (anterior / "hallazgos.json").is_file():
        total_anterior = len(leer_hallazgos(anterior / "hallazgos.json"))
    fecha = str(meta.get("fin") or "")[:16].replace("T", " ")
    return EscaneoRepo(dir_repo.name, ultimo.name, fecha, hallazgos, carriles, total_anterior)


def generar_consolidado(base: Path) -> Path:
    if not base.is_dir():
        raise ErrorConfiguracion(f"no existe la carpeta de informes: {base}")
    escaneos, avisos = [], []
    for dir_repo in sorted(p for p in base.iterdir() if p.is_dir() and not p.is_symlink()):
        try:
            escaneo = _cargar_escaneo_repo(dir_repo)
        except (ErrorConfiguracion, ValueError) + ERRORES_LECTURA as error:
            avisos.append(f"{dir_repo.name}: no se pudo leer el último escaneo ({error})")
            continue
        if escaneo is not None:
            escaneos.append(escaneo)
    productos = cargar_productos(base)
    fecha = ahora_utc().strftime("%Y-%m-%d %H:%M")
    filas = filas_por_producto(escaneos, productos)
    destino = base / "informe_global.html"
    escribir_texto(destino, render_consolidado(filas, fecha, __version__, avisos))

    # Los grupos no alteran la identidad de los repos ni los informes históricos.
    # Se toman los últimos resultados existentes por repo, sin volver a escanear.
    config = base.parent / "config"
    for clave, grupo in colecciones.cargar(config).items():
        miembros = set(grupo["repos"])
        seleccion = [escaneo for escaneo in escaneos if escaneo.repo in miembros]
        faltantes = sorted(miembros - {escaneo.repo for escaneo in seleccion})
        notas = [f"{repo}: todavía no tiene un informe de escaneo." for repo in faltantes]
        destino_grupo = base / "colecciones" / f"{clave}.html"
        escribir_texto(destino_grupo, render_consolidado(
            filas_por_producto(seleccion, productos), fecha, __version__, notas,
            titulo=f"Informe de la colección: {grupo['nombre']}"))
    return destino
