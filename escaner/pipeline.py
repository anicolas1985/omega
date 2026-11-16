"""Orquesta un escaneo: copia aislada → herramientas en paralelo → procesamiento → zip."""
from __future__ import annotations

import os
import shutil
from dataclasses import asdict, replace
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Callable

from . import __version__
from .archivos import (ahora_utc, cambiar_propietario, comprimir, devolver_propiedad, escribir_json, escribir_texto,
                       leer_commit, leer_json, nombre_escaneo)
from .bases import consultar_bases
from .carriles import (SALIDAS, Carril, Contexto, carril_bearer_dataflow, carril_trivy_sca, carriles_cdxgen_separados,
                       comando_lock_npm, paquetes_semgrep, planificar)
from .config import (ConfigEscaneo, Identidad, Instalacion, en_contenedor, instalacion_actual, resolver_usuario_herramientas,
                     validar_config)
from .copia import Trabajo, copia_de_trabajo, preparar_para_herramientas
from .deteccion import Deteccion, deteccion_a_dict, detectar_repo
from .ejecucion import EntornoHerramientas, crear_entorno, ejecutar_carril, ejecutar_en_paralelo
from .endpoints import endpoint_a_dict, extraer_endpoints
from .estructura import leer_estructura
from .repos import origen_de as repos_origen_de
from .practicas import higiene
from .errores import ArchivoDemasiadoGrande, ErrorConfiguracion, SalidaIlegible
from .modelo import ResultadoCarril
from .normalizar import rutas_relativas_bom, separar_sbom_cbom
from .progreso import Progreso
from .procesamiento import OpcionesProceso, ResumenProceso, procesar_escaneo

MAXIMO_LOCKS_NODE = 20
INTENTOS_NOMBRE = 10
# Variables que las herramientas necesitan para salir a internet detrás de un proxy corporativo.
# Los tokens (GH_TOKEN, DD_TOKEN) quedan afuera a propósito.
VARIABLES_HEREDADAS = ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
                       "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE")


def variables_herramientas(inst: Instalacion, home: Path) -> dict[str, str]:
    variables = {
        "PATH": inst.path_herramientas(),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "XDG_CACHE_HOME": str(home / ".cache"),
        "TMPDIR": str(home / "tmp"),
        "TRIVY_CACHE_DIR": str(inst.bases / "trivy"),
        "GRYPE_DB_CACHE_DIR": str(inst.bases / "grype"),
        # OSV busca su base en <esto>/osv-scalibr/<ecosistema>/all.zip (OSV-Scanner 2.7).
        "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(inst.bases / "osv"),
        "BEARER_DISABLE_VERSION_CHECK": "true",
        "SEMGREP_SEND_METRICS": "off",
    }
    variables.update({k: os.environ[k] for k in VARIABLES_HEREDADAS if os.environ.get(k)})
    return variables


def _carpeta_versionada(base: Path, inicio: datetime, commit: str) -> Path:
    # Dos escaneos del mismo commit en el mismo segundo chocarían: se corre el nombre un segundo.
    for desfase in range(INTENTOS_NOMBRE):
        destino = base / nombre_escaneo(inicio + timedelta(seconds=desfase), commit)
        if not destino.exists():
            return destino
    raise ErrorConfiguracion(f"no se pudo elegir un nombre libre para el escaneo en {base}")


def preparar_destino(cfg: ConfigEscaneo, inicio: datetime, commit: str) -> Path:
    if cfg.out is not None:
        destino = cfg.out
        if destino.exists() and any(destino.iterdir()):
            raise ErrorConfiguracion(f"la carpeta de salida ya existe y no está vacía: {destino}")
    else:
        destino = _carpeta_versionada(cfg.out_base / cfg.repo_name, inicio, commit)
    (destino / "logs").mkdir(parents=True, exist_ok=True)
    (destino / "extra").mkdir(exist_ok=True)
    return destino


def resolver_locks(trabajo: Trabajo, det: Deteccion, entorno: EntornoHerramientas, timeout: int,
                   informar: Callable[[str], None]) -> list[str]:
    avisos = []
    carpetas = det.node_sin_lock[:MAXIMO_LOCKS_NODE]
    if len(det.node_sin_lock) > MAXIMO_LOCKS_NODE:
        avisos.append(f"Hay {len(det.node_sin_lock)} proyectos Node sin lockfile; se resolvieron los primeros {MAXIMO_LOCKS_NODE}.")
    for indice, carpeta in enumerate(carpetas):
        carril = replace(comando_lock_npm(trabajo.repo / carpeta, timeout), nombre=f"npm-lock-{indice}")
        resultado = ejecutar_carril(carril, entorno)
        informar(f"  [lockfile] {carpeta}: {resultado.estado}")
        if resultado.estado != "ok":
            avisos.append(f"No se pudo generar package-lock.json en {carpeta}: SCA puede quedar incompleto ahí.")
    return avisos


def encadenar(ctx: Contexto, det: Deteccion,
                     informar: Callable[[str], None]) -> Callable[[Carril, ResultadoCarril], list[Carril]]:
    """Carriles que dependen de otro: Trivy sobre el SBOM de cdxgen (o el respaldo) y Bearer de a uno."""

    def al_terminar(carril: Carril, resultado: ResultadoCarril) -> list[Carril]:
        if carril.nombre == "bearer":
            return [carril_bearer_dataflow(ctx)]
        if carril.nombre == "cdxgen":
            if resultado.estado == "ok":
                try:
                    sbom, cbom = separar_sbom_cbom(rutas_relativas_bom(leer_json(carril.salida), str(ctx.repo)))
                    # La CBOM se guarda solo si se pidió: si no, cdxgen ni buscó criptografía y un archivo vacío
                    # haría creer que se revisó y no había nada.
                    partes = [("cdxgen-sbom", sbom)] + ([("cdxgen-cbom", cbom)] if "cbom" in ctx.grupos else [])
                    for nombre, contenido in partes:
                        ruta = ctx.salidas / SALIDAS[nombre]
                        escribir_json(ruta, contenido)
                        # escribir_json deja 0600 (root); Trivy corre como el usuario de herramientas y debe leerlo.
                        os.chmod(ruta, 0o644)
                    carril.salida.unlink()
                    if "sca" not in ctx.grupos:
                        return []
                    return [carril_trivy_sca(ctx, ctx.salidas / SALIDAS["cdxgen-sbom"])]
                except (SalidaIlegible, ArchivoDemasiadoGrande) as error:
                    informar(f"  cdxgen unificado dejó una salida ilegible ({error})")
            informar("  cdxgen unificado falló: se corren SBOM y CBOM por separado")
            return carriles_cdxgen_separados(ctx, det)
        if carril.nombre == "cdxgen-sbom" and resultado.estado in ("ok", "parcial") and "sca" in ctx.grupos:
            return [carril_trivy_sca(ctx, carril.salida)]
        return []

    return al_terminar


def consolidar_resultados(resultados: list[ResultadoCarril], no_corren: list[ResultadoCarril]) -> list[ResultadoCarril]:
    por_nombre = {r.nombre: r for r in resultados}
    if "cdxgen-sbom" in por_nombre and "cdxgen" in por_nombre:
        # El respaldo cubrió lo que faltaba: la corrida unificada no resta cobertura.
        unificado = por_nombre["cdxgen"]
        por_nombre["cdxgen"] = replace(unificado, estado="omitido",
                                       motivo=f"corrida unificada falló ({unificado.motivo}); se usaron dos corridas")
    if "trivy-sca" not in por_nombre and not any(o.nombre == "trivy-sca" for o in no_corren):
        por_nombre["trivy-sca"] = ResultadoCarril("trivy-sca", "fallo", motivo="no corrió: no se generó el SBOM")
    for omitido in no_corren:
        por_nombre.setdefault(omitido.nombre, omitido)
    return sorted(por_nombre.values(), key=lambda r: r.nombre)


def recoger_salidas(salidas: Path, destino: Path) -> None:
    """Pasa las salidas al escaneo; lo que no es una salida conocida va a extra/. Los enlaces no se siguen."""
    conocidas = set(SALIDAS.values())
    renombres = {Path("checkov") / "results_sarif.sarif": SALIDAS["checkov"]}
    for ruta in sorted(salidas.rglob("*")):
        if ruta.is_symlink() or not ruta.is_file():
            continue
        relativa = ruta.relative_to(salidas)
        if relativa in renombres:
            final = destino / renombres[relativa]
        elif str(relativa) in conocidas:
            final = destino / relativa
        else:
            final = destino / "extra" / relativa
        final.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(ruta), final)


def _copiar_lock(inst: Instalacion, destino: Path) -> dict:
    if not inst.lock.is_file():
        return {}
    try:
        datos = leer_json(inst.lock, 1024 * 1024)
    except (SalidaIlegible, ArchivoDemasiadoGrande):
        return {}
    escribir_json(destino / "tools.lock.json", datos)
    return datos if isinstance(datos, dict) else {}


def _ejecutar_herramientas(cfg: ConfigEscaneo, inst: Instalacion, identidad: Identidad, det: Deteccion,
                           rutas: list[str], destino: Path, informar: Callable[[str], None],
                           progreso: Progreso | None = None) -> tuple[list[ResultadoCarril], dict]:
    progreso = progreso or Progreso(None)
    base_trabajo = inst.trabajo if os.geteuid() == 0 or inst.trabajo_propio else None
    with copia_de_trabajo(cfg.repo, base_trabajo, identidad, cfg.conservar_copia) as trabajo:
        home = trabajo.raiz / "home"
        home.mkdir(mode=0o700)
        (home / "tmp").mkdir(mode=0o700)
        cambiar_propietario(home, identidad.uid, identidad.gid)
        entorno = crear_entorno(identidad.usuario, variables_herramientas(inst, home), destino / "logs", cfg.verbose)

        avisos = []
        if trabajo.enlaces_quitados:
            avisos.append(f"Se quitaron {trabajo.enlaces_quitados} enlace(s) simbólico(s) que apuntaban fuera del repo.")
        if cfg.resolver_lock and det.node_sin_lock:
            preparar_para_herramientas(trabajo, identidad, permitir_escritura=True)
            avisos += resolver_locks(trabajo, det, entorno, cfg.timeout, informar)
        preparar_para_herramientas(trabajo, identidad, permitir_escritura=False)

        endpoints = extraer_endpoints(trabajo.repo, rutas, det.openapi)
        escribir_json(destino / "extra" / "endpoints.json", [endpoint_a_dict(e) for e in endpoints])
        escribir_json(destino / "extra" / "estructura.json", leer_estructura(trabajo.repo, rutas, endpoints))
        if "practicas" in cfg.grupos:
            escribir_json(destino / "extra" / "higiene.json", higiene(trabajo.repo, rutas, det))
        bases = consultar_bases(entorno)

        ctx = Contexto(trabajo.repo, trabajo.salidas, inst.reglas_datos, cfg.timeout, cfg.actualizar_bases,
                       cfg.grupos, cfg.marcos)
        carriles, no_corren = planificar(ctx, det)
        informar(f"Carriles: {', '.join(c.nombre for c in carriles)} (de a {cfg.paralelo})")
        progreso.planificar(carriles, no_corren)

        def ejecutar_con_progreso(carril):
            progreso.empezar(carril.nombre)
            resultado = ejecutar_carril(carril, entorno=entorno)
            progreso.terminar(carril.nombre, resultado.estado, resultado.duracion_s, resultado.motivo)
            return resultado

        resultados = ejecutar_en_paralelo(carriles, ejecutar_con_progreso, cfg.paralelo,
                                          cfg.latido, encadenar(ctx, det, informar), informar)
        recoger_salidas(trabajo.salidas, destino)
        extra = {"raiz_copia": str(trabajo.repo), "bases": bases, "avisos_escaneo": avisos}
    return consolidar_resultados(resultados, no_corren), extra


def escanear_repo(cfg: ConfigEscaneo, inst: Instalacion | None = None,
                  informar: Callable[[str], None] = print) -> tuple[Path, ResumenProceso]:
    validar_config(cfg)
    inst = inst or instalacion_actual()
    if not inst.bin.is_dir():
        arreglo = "reconstruí la imagen con ./construir.sh" if en_contenedor() else "corré sudo bash install_tools.sh"
        raise ErrorConfiguracion(f"las herramientas no están instaladas en {inst.bin}: {arreglo}")
    identidad = resolver_usuario_herramientas()
    if identidad.usuario is None and not en_contenedor():
        informar("AVISO: las herramientas corren con el usuario actual (sin aislamiento).")

    inicio = ahora_utc()
    commit, rama = leer_commit(cfg.repo)
    destino = preparar_destino(cfg, inicio, commit)
    informar(f"Escaneando {cfg.repo_name} ({commit[:7] or 'sin commit'}) → {destino}")
    progreso = Progreso.desde_entorno()
    progreso.iniciar(cfg.repo_name, commit)

    det, rutas = detectar_repo(cfg.repo)
    escribir_json(destino / "detected.json", deteccion_a_dict(det))
    informar(f"Detectado: {', '.join(det.lenguajes) or 'sin lenguajes reconocidos'}"
             f"{' · ' + ', '.join(det.tecnologias) if det.tecnologias else ''}")

    carriles, extra = _ejecutar_herramientas(cfg, inst, identidad, det, rutas, destino, informar, progreso)
    progreso.etapa("procesando")
    if det.truncado:
        extra["avisos_escaneo"].append("El repo tiene demasiados archivos: la detección de lenguajes se hizo sobre una parte.")

    escribir_json(destino / "resumen.json", {"carriles": [asdict(c) for c in carriles]})
    escribir_json(destino / "metadata.json", {
        "version_escaner": __version__, "repo": cfg.repo_name, "commit": commit, "rama": rama,
        "inicio": inicio.isoformat(), "fin": ahora_utc().isoformat(), "paquetes_semgrep": list(paquetes_semgrep(det)),
        "herramientas": _copiar_lock(inst, destino), "grupos": sorted(cfg.grupos), "marcos": sorted(cfg.marcos), **extra,
        # Un repo subido como .zip no tiene commit: queda de qué archivo salió y su sha256.
        **({"origen": origen} if (origen := repos_origen_de(cfg.repo)) else {}),
    })

    opciones = OpcionesProceso(cfg.sin_kev, cfg.dd_severidad_por_prioridad, cfg.generar_informe, cfg.generar_diagramas)
    resumen = procesar_escaneo(destino, opciones, inst, versionado=cfg.out_base is not None, fuente=cfg.repo)

    if cfg.out_base is not None:
        escribir_texto(destino.parent / "ultimo.txt", destino.name + "\n")
    if cfg.generar_zip:
        comprimir(destino, destino.with_name(destino.name + ".zip"))
    devolver_propiedad(destino.parent if cfg.out_base is not None else destino)
    progreso.etapa("terminado")
    return destino, resumen
