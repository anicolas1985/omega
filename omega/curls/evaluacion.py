"""Pruebas curl dentro de la evaluación (etapa 3 de docs/curls-adhoc-diseno.md, sección 11).

Corre en el Core, nunca en el Worker ni en los Jobs de motores: solo el Core lee la bóveda y solo él tiene salida
a los hosts declarados. El Worker pide la ejecución por la ruta interna `/internal/curls/{eid}` con la credencial de
la evaluación (api._interna_curls). Los resultados quedan en `curl_resultados`, uno por paso y uno por prueba
(paso «*») que lleva el veredicto de toda la prueba y la captura. Todo texto guardado ya salió tapado de
`variables.ejecutar_prueba`; acá solo se recorta.

Sin pruebas vigentes para el repositorio de la evaluación no se abre ninguna conexión ni se escribe nada.
"""
from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .. import catalog, data
from . import almacen, captura
from . import limites as L

CAPACIDAD = "Pruebas HTTP ad-hoc"
REGLA = "curl-prueba"
RESUMEN = "*"            # «paso» de la fila que resume la prueba entera
CONCURRENCIA = 2
TOTAL_MAX_S = 600        # tope de toda la fase por evaluación; lo que no arrancó queda como error
# Peor caso de la fase: la última prueba puede arrancar justo antes del tope total y durar hasta PRUEBA_MAX_S más un
# pedido en curso; el margen cubre redirecciones. El Worker espera esto, no menos, para no rendirse con el Core corriendo.
ESPERA_MAX_S = TOTAL_MAX_S + L.PRUEBA_MAX_S + L.PASO_MAX_S + 120
MAX_TEXTO = 500
MAX_SVG_INFORME = 4_000_000  # tope agregado de capturas SVG dentro de un informe (HTML o PDF); cada una admite hasta 2 MB
VEREDICTO = {"cumplida": "cumple", "incumplida": "no_cumple", "error": "error", "omitido": "error",
             "no_ejecutada": "error"}
SEVERIDAD = {"critica": "critica", "alta": "alta", "media": "media", "baja": "baja", "info": "informativa"}

_EN_CURSO: set[str] = set()
_CERROJO = threading.Lock()


def initialize(con) -> None:
    con.executescript("""
    CREATE TABLE IF NOT EXISTS curl_resultados(
      evaluation_id TEXT NOT NULL, prueba_id TEXT NOT NULL, paso TEXT NOT NULL,
      revision INTEGER NOT NULL, objeto TEXT NOT NULL, nombre TEXT NOT NULL,
      veredicto TEXT NOT NULL CHECK(veredicto IN ('cumple','no_cumple','error')),
      motivo TEXT NOT NULL DEFAULT '', asercion TEXT NOT NULL DEFAULT '',
      esperado TEXT NOT NULL DEFAULT '', obtenido TEXT NOT NULL DEFAULT '',
      inicio TEXT NOT NULL, duracion_ms INTEGER NOT NULL DEFAULT 0,
      captura_hash TEXT NOT NULL DEFAULT '', captura_svg TEXT NOT NULL DEFAULT '',
      severidad TEXT NOT NULL DEFAULT 'media',
      bloqueante INTEGER NOT NULL DEFAULT 0, error_cuenta INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(evaluation_id, prueba_id, paso));
    """)


def aplicables(repo: str | None) -> list[dict]:
    """Pruebas vigentes definidas en el repositorio o en sus ancestros (componente, producto, institución)."""
    if not repo or not catalog.one(repo):
        return []
    return [p for nodo in almacen._linea(repo) for p in almacen.listar(nodo["id"])]


def hay_pruebas(eid: str) -> bool:
    """Consulta barata que usa el Worker para no llamar al Core si no hay nada que ejecutar."""
    evaluacion = data.get(eid)
    return bool(evaluacion and aplicables(evaluacion.get("repository_id")))


def _recortar(valor) -> str:
    return str(valor or "")[:MAX_TEXTO]


def _primera_fallida(asercion) -> dict | None:
    """Hoja del criterio que falló primero (los combinadores traen `hijos`)."""
    if not isinstance(asercion, dict) or asercion.get("cumplida", True):
        return None
    for hijo in asercion.get("hijos") or []:
        hoja = _primera_fallida(hijo)
        if hoja:
            return hoja
    return asercion


def _cantidad_fallidas(asercion) -> int:
    """Hojas fallidas de un criterio (los combinadores traen `hijos`)."""
    if not isinstance(asercion, dict) or asercion.get("cumplida", True):
        return 0
    return sum(_cantidad_fallidas(h) for h in asercion.get("hijos") or []) or 1


def _obtenido(hoja, asercion) -> str:
    """Lo obtenido por la primera aserción fallida; si fallaron otras del mismo paso lo indica («y N más»)."""
    otras = _cantidad_fallidas(asercion) - 1
    texto = _recortar(hoja and hoja.get("obtenido"))
    return f"{texto} (y {otras} más fallaron en este paso)" if hoja and otras > 0 else texto


def _filas(eid: str, prueba: dict, resultado: dict, inicio: str) -> list[tuple]:
    p, cuerpo = prueba, prueba["prueba"]
    svg = captura.generar(resultado, nombre=cuerpo["nombre"]) if resultado.get("pasos") else ""
    base = (eid, p["id"])
    comunes = (p["revision"], p["objeto"], cuerpo["nombre"][:200])
    sev = SEVERIDAD.get(cuerpo.get("severidad", "media"), "media")
    marcas = (int(bool(cuerpo.get("bloqueante"))), int(bool(cuerpo.get("error_cuenta_incumplimiento"))))
    filas, primera = [], None
    for paso in resultado.get("pasos") or []:
        hoja = _primera_fallida(paso.get("aserciones"))
        primera = primera or (hoja and (paso["id"], hoja, paso.get("aserciones")))
        contado = bool(paso.get("error_contado"))  # error de conexión que la prueba pidió contar como incumplimiento
        filas.append((*base, paso["id"], *comunes, VEREDICTO.get(paso["estado"], "error"), _recortar(paso.get("motivo")),
                      _recortar(hoja and hoja.get("descripcion")) or ("No se pudo conectar con el servicio" if contado else ""),
                      _recortar(hoja and hoja.get("esperado")) or ("una respuesta del servicio" if contado else ""),
                      _obtenido(hoja, paso.get("aserciones")) or (_recortar(paso.get("motivo")) if contado else ""),
                      inicio, int(paso.get("duracion_ms") or 0), "", "", sev, *marcas))
    estado = resultado.get("estado", "error")
    motivo = ""
    if estado == "no_ejecutada" or not resultado.get("pasos"):
        motivo = " ".join(resultado.get("advertencias") or []) or "La prueba no se ejecutó"
    elif estado != "cumplida":
        motivo = next((f[7] for f in filas if f[7]), "")
    paso_fallido, hoja, aserciones = primera or ("", None, None)
    filas.append((*base, RESUMEN, *comunes, VEREDICTO.get(estado, "error"), _recortar(motivo),
                  _recortar(hoja and hoja.get("descripcion")), _recortar(hoja and hoja.get("esperado")),
                  _obtenido(hoja, aserciones), inicio,
                  sum(int(x.get("duracion_ms") or 0) for x in resultado.get("pasos") or []),
                  captura.hash_captura(svg) if svg else "", svg, sev, *marcas))
    return filas


def _correr(eid: str, prueba: dict, repo: str, inicio_total: float, ejecutar_pedido) -> list[tuple]:
    inicio = data.now()
    if data.state(eid) != "running":
        resultado = {"estado": "error", "pasos": [], "advertencias": ["No se ejecutó: la evaluación ya no está en ejecución"]}
    elif time.monotonic() - inicio_total > TOTAL_MAX_S:
        resultado = {"estado": "error", "pasos": [], "advertencias": [
            f"No se ejecutó: se agotó el tiempo total de las pruebas de la evaluación ({TOTAL_MAX_S} s)"]}
    else:
        try:
            resultado = almacen.ejecutar(prueba["objeto"], prueba["id"], ejecutar_pedido=ejecutar_pedido, repo=repo, eid=eid)
        except Exception as exc:  # una prueba rota no debe tirar las demás ni mostrar detalles internos
            mensaje = getattr(exc, "mensaje", None) or (str(exc) if type(exc).__name__ == "EntradaInvalida" else "")
            resultado = {"estado": "error", "pasos": [], "advertencias": [
                _recortar(mensaje) or "No se pudo ejecutar la prueba (" + type(exc).__name__ + ")"]}
    return _filas(eid, prueba, resultado, inicio)


def ejecutar_evaluacion(eid: str, ejecutar_pedido=None) -> dict:
    """Ejecuta las pruebas aplicables y guarda los resultados (reemplaza los de una corrida anterior)."""
    with _CERROJO:
        if eid in _EN_CURSO:
            raise RuntimeError("Las pruebas de esta evaluación ya están corriendo")
        _EN_CURSO.add(eid)
    try:
        evaluacion = data.get(eid)
        repo = evaluacion.get("repository_id") if evaluacion else None
        pruebas = aplicables(repo)
        if not pruebas:
            return {"pruebas": 0, "cumplen": 0, "no_cumplen": 0, "errores": 0}
        inicio_total = time.monotonic()
        with ThreadPoolExecutor(max_workers=CONCURRENCIA) as pool:
            tandas = list(pool.map(lambda p: _correr(eid, p, repo, inicio_total, ejecutar_pedido), pruebas))
        if data.state(eid) != "running":  # cancelada durante la fase: no se guarda nada
            return {"pruebas": len(pruebas), "cumplen": 0, "no_cumplen": 0, "errores": 0, "descartado": True}
        with data.connect() as con:
            con.execute("DELETE FROM curl_resultados WHERE evaluation_id=?", (eid,))
            con.executemany("INSERT INTO curl_resultados VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            [fila for tanda in tandas for fila in tanda])
        resumen = [f for tanda in tandas for f in tanda if f[2] == RESUMEN]
        return {"pruebas": len(pruebas), "cumplen": sum(f[6] == "cumple" for f in resumen),
                "no_cumplen": sum(f[6] == "no_cumple" for f in resumen),
                "errores": sum(f[6] == "error" for f in resumen)}
    finally:
        with _CERROJO:
            _EN_CURSO.discard(eid)


def registrar_fallo(eid: str, motivo: str) -> None:
    """El Worker no pudo pedirle al Core la ejecución: cada prueba queda como error, nunca como cumplida ni ausente.
    No pisa nada: si el Core ya guardó resultados (corrida lenta o pedido repetido) quedan los reales, y si el Core
    termina después, sus resultados reemplazan estos errores."""
    evaluacion = data.get(eid)
    inicio = data.now()
    filas = [(eid, p["id"], RESUMEN, p["revision"], p["objeto"], p["prueba"]["nombre"][:200], "error", _recortar(motivo),
              "", "", "", inicio, 0, "", "", SEVERIDAD.get(p["prueba"].get("severidad", "media"), "media"),
              int(bool(p["prueba"].get("bloqueante"))), int(bool(p["prueba"].get("error_cuenta_incumplimiento"))))
             for p in aplicables(evaluacion.get("repository_id") if evaluacion else None)]
    with data.connect() as con:
        if not con.execute("SELECT 1 FROM curl_resultados WHERE evaluation_id=? LIMIT 1", (eid,)).fetchone():
            con.executemany("INSERT OR IGNORE INTO curl_resultados VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", filas)


def resultados(eid: str) -> list[dict]:
    """Resultados por prueba y paso para la API. No incluye el SVG, solo su huella."""
    with data.connect() as con:
        filas = con.execute(
            "SELECT prueba_id, paso, revision, objeto, nombre, veredicto, motivo, asercion, esperado, obtenido, inicio, "
            "duracion_ms, captura_hash, severidad, bloqueante, error_cuenta FROM curl_resultados WHERE evaluation_id=? "
            "ORDER BY nombre, prueba_id, paso<>'*', rowid", (eid,)).fetchall()
    pruebas: dict[str, dict] = {}
    for f in filas:
        item = {k: f[k] for k in f.keys()}
        item["bloqueante"], item["error_cuenta"] = bool(item["bloqueante"]), bool(item["error_cuenta"])
        if f["paso"] == RESUMEN:
            pruebas[f["prueba_id"]] = {**item, "pasos": pruebas.get(f["prueba_id"], {}).get("pasos", [])}
        else:
            pruebas.setdefault(f["prueba_id"], {"pasos": []})["pasos"].append(item)
    return [p for p in pruebas.values() if "veredicto" in p]


def capturas(eid: str) -> list[dict]:
    """Resultados por prueba y paso (como `resultados`) más la captura SVG ya enmascarada, para el informe HTML y el PDF.

    Solo trae SVG que pasa la lista blanca de `captura.es_confiable`: la fila podría haberse alterado en la base.
    El total de SVG está acotado por MAX_SVG_INFORME: las capturas que ya no entran vuelven con `svg` vacío y
    `svg_omitido` verdadero, para que el informe lo avise (la captura sigue disponible por la API)."""
    try:
        with data.connect() as con:
            svgs = {f["prueba_id"]: f["captura_svg"] for f in con.execute(
                "SELECT prueba_id, captura_svg FROM curl_resultados WHERE evaluation_id=? AND paso=?", (eid, RESUMEN))}
    except sqlite3.Error:  # un informe armado fuera de una base (portátil, de prueba) sigue sin la sección
        return []
    salida, usado = [], 0
    for r in resultados(eid):
        svg = svgs.get(r["prueba_id"], "")
        svg = svg if captura.es_confiable(svg) else ""
        omitido = bool(svg) and usado + len(svg) > MAX_SVG_INFORME
        if omitido:
            svg = ""
        usado += len(svg)
        salida.append({**r, "svg": svg, "svg_omitido": omitido})
    return salida


def captura_de(eid: str, prueba: str) -> str | None:
    """SVG de una prueba de la evaluación, o None si no hay o no es confiable."""
    with data.connect() as con:
        fila = con.execute("SELECT captura_svg FROM curl_resultados WHERE evaluation_id=? AND prueba_id=? AND paso=?",
                           (eid, prueba, RESUMEN)).fetchone()
    svg = fila["captura_svg"] if fila else ""
    return svg if svg and captura.es_confiable(svg) else None


def hallazgos(eid: str) -> list[dict]:
    """Datos para armar los hallazgos: un incumplimiento por paso con aserción fallida, y un error por prueba.
    La identidad depende de prueba, paso y aserción, no de lo que respondió el servidor."""
    salida = []
    with data.connect() as con:
        filas = con.execute(
            "SELECT prueba_id, paso, nombre, veredicto, motivo, asercion, severidad, captura_hash, bloqueante "
            "FROM curl_resultados WHERE evaluation_id=? ORDER BY prueba_id, paso", (eid,)).fetchall()
    huellas = {f["prueba_id"]: f["captura_hash"] for f in filas if f["paso"] == RESUMEN}
    for f in filas:
        if f["veredicto"] == "no_cumple" and f["paso"] != RESUMEN:
            clave = hashlib.sha256(f["asercion"].encode("utf-8")).hexdigest()[:12]
            salida.append({"path": f"curl:{f['prueba_id']}:{f['paso']}:{clave}", "severidad": f["severidad"],
                           "mensaje": f"Prueba «{f['nombre']}» no cumple: {f['asercion'] or f['motivo']}",
                           "captura_hash": huellas.get(f["prueba_id"], ""), "bloqueante": bool(f["bloqueante"])})
        elif f["veredicto"] == "error" and f["paso"] == RESUMEN:
            salida.append({"path": f"curl:{f['prueba_id']}:error", "severidad": "informativa",
                           "mensaje": f"Prueba «{f['nombre']}» (severidad declarada: {f['severidad']}): no se pudo ejecutar, "
                                      f"no se evaluó su criterio: {f['motivo'] or 'sin detalle'}",
                           "captura_hash": f["captura_hash"], "error": True,
                           "bloqueante": bool(f["bloqueante"])})
    return salida
