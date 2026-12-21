"""Worker independiente: Core no recibe permisos Kubernetes."""
from __future__ import annotations

import http.client
import re
import signal
import threading
import time
import urllib.parse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

from . import config, data
from .kube import API, ETAPA_DEPS, NS, PVC, SECRET, Kubernetes, credential_name, execution_details, job_spec, secret_spec, volume_name, volume_spec

from .engines import CONTRACTS, enabled_images
MOTOR_IMAGES = enabled_images()

IMAGE = config.IMAGE
DIGEST_IMAGE = config.patron_imagen("backend")
# En Docker local la imagen del backend puede ser la construida por el instalador: con etiqueta fija o digest.
LOCAL_IMAGE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,200}(:[A-Za-z0-9._-]{1,128})?(@sha256:[0-9a-f]{64})?$")
STOP = threading.Event()


def ejecutor():
    """Cliente de ejecución según OMEGA_EJECUTOR: Jobs de Kubernetes o contenedores de Docker."""
    if config.EJECUTOR == "docker":
        from .ejecutor_docker import Docker
        return Docker()
    return Kubernetes()


def imagen_valida(image: str) -> bool:
    if config.EJECUTOR == "docker":
        return bool(LOCAL_IMAGE.fullmatch(image)) and (":" in image.rsplit("/", 1)[-1] or "@" in image) \
            and not image.endswith(":latest")
    return bool(DIGEST_IMAGE.fullmatch(image))


def stage_result(kube, name, outcome, details):
    code = None
    if outcome in ("succeeded", "failed", "timed_out"):
        if hasattr(kube, "pod_result"):
            code, timings = kube.pod_result(name)
            if timings:
                details["pod_seconds"] = timings
        elif outcome != "timed_out":
            code = kube.exit_code(name)
    detail = kube.job_diagnostic(name) if outcome != "succeeded" else ""
    log = kube.log_tail(name) if outcome in ("failed", "timed_out") else ""
    return code, detail, log


def process_engine(kube: Kubernetes, evaluation: dict, motor: str) -> str:
    eid = evaluation["id"]
    pvc = volume_name(eid, motor)
    created: list[str] = []
    pvc_created = False
    outcome = "failed"
    clean = True
    current_stage: str | None = None
    cancel_requested = lambda: data.state(eid) == "cancelling" or STOP.is_set()
    try:
        if cancel_requested():
            outcome = "cancelled"
        else:
            kube.create(PVC, volume_spec(eid, motor))
            pvc_created = True
            etapas = ("prepare", "deps", "scan", "collect") if motor in ETAPA_DEPS else ("prepare", "scan", "collect")
            for stage in etapas:
                if cancel_requested():
                    outcome = "cancelled"
                    break
                current_stage = stage
                data.start_task(eid, motor, stage)
                name = "omega-" + eid[3:] + "-" + motor + "-" + stage
                use_bases = (stage == "scan" and motor in ("grype", "osv", "trivy", "trivy-fs", "trivy-image")
                             and getattr(kube, "offline_bases_ready", lambda: False)())
                job = job_spec(eid, motor, stage, MOTOR_IMAGES[motor], IMAGE, evaluation.get("checks"),
                               core_url=evaluation.get("core_url"), offline_bases=use_bases)
                if stage == "scan" and motor in evaluation.get("commands", {}):
                    job["spec"]["template"]["spec"]["containers"][0]["command"] = evaluation["commands"][motor]
                admitted = kube.create(API, job)
                created.append(name)
                details = execution_details(admitted)
                data.record_execution(eid, motor, stage, details)
                data.heartbeat(eid, motor, stage, name)
                captured = []

                def capture_timeout():
                    # El ejecutor elimina el Job al volver de este callback.
                    captured.append(stage_result(kube, name, "timed_out", details))

                outcome = kube.wait_job(name, cancelled=cancel_requested,
                                        timeout=900 if stage in ("scan", "deps") else 180,
                                        tick=lambda: data.heartbeat(eid, motor, stage),
                                        before_timeout_delete=capture_timeout)
                code, detail, log = captured[0] if captured else stage_result(kube, name, outcome, details)
                if "pod_seconds" in details:
                    data.record_execution(eid, motor, stage, details)
                data.set_exit_code(eid, motor, stage, code)
                data.finish_task(eid, motor, stage, outcome, detail)
                if outcome in ("failed", "timed_out"):
                    data.record_log(eid, motor, stage, log)
                if detail:
                    print("OMEGA Worker:", motor, stage, outcome, detail, flush=True)
                current_stage = None
                if outcome != "succeeded":
                    break
    except Exception as exc:
        print("OMEGA Worker: error en", motor, type(exc).__name__, flush=True)
        if current_stage:
            try:
                data.finish_task(eid, motor, current_stage, "failed",
                                 "Fallo de orquestación del Job")
            except Exception:
                pass
        outcome = "failed"
    finally:
        # Un Job solo termina de forma segura cuando todos sus Pods desaparecen.
        data.start_task(eid, motor, "cleanup")
        for name in reversed(created):
            try:
                kube.delete(API, name)
                kube.wait_deleted(name, timeout=90)
            except Exception as exc:
                print("OMEGA Worker: limpieza no confirmada de", name,
                      type(exc).__name__, flush=True)
                clean = False
        if pvc_created and clean:
            try:
                kube.delete(PVC, pvc)
            except Exception as exc:
                print("OMEGA Worker: PVC pendiente de limpieza", pvc,
                      type(exc).__name__, flush=True)
                clean = False
        data.finish_task(eid, motor, "cleanup",
                         "succeeded" if clean else "cleanup_failed")
    return outcome if clean else "cleanup_failed"


def run_dag(kube: Kubernetes, evaluation: dict, runner=None) -> dict[str, str]:
    """Ejecuta los motores habilitados respetando dependencias del contrato.

    Cada motor arranca cuando sus dependencias terminaron bien; si alguna falló, quedó bloqueada
    o hubo cancelación, el motor queda «blocked» con su motivo. Las ramas independientes siguen.
    """
    eid = evaluation["id"]
    runner = runner or process_engine
    pending = [m for m in CONTRACTS if m in MOTOR_IMAGES and m in evaluation.get("motors", MOTOR_IMAGES)]
    results: dict[str, str] = {}
    running = {}
    # Mantener el cupo hasta que el motor termine también la limpieza de sus recursos.
    max_motores = config.WORKER_MAX_MOTORES
    with ThreadPoolExecutor(max_workers=max_motores) as pool:
        while pending or running:
            for motor in list(pending):
                if len(running) >= max_motores:
                    break
                deps = CONTRACTS[motor]["depends"]
                if any(d in MOTOR_IMAGES and d not in results for d in deps):
                    continue
                pending.remove(motor)
                if all(results.get(d) == "succeeded" for d in deps) and data.state(eid) == "running" \
                        and not STOP.is_set():
                    running[motor] = pool.submit(runner, kube, evaluation, motor)
                else:
                    data.start_task(eid, motor, "scan")
                    data.finish_task(eid, motor, "scan", "blocked",
                                     "Dependencia sin resultado válido (" + ", ".join(deps) +
                                     ") o evaluación cancelada")
                    results[motor] = "blocked"
            if not running:
                if pending:  # dependencias imposibles de satisfacer: no esperar indefinidamente
                    for motor in pending:
                        data.start_task(eid, motor, "scan")
                        data.finish_task(eid, motor, "scan", "blocked", "Dependencias del DAG sin resolver")
                        results[motor] = "blocked"
                    pending.clear()
                break
            done, _ = wait(list(running.values()), return_when=FIRST_COMPLETED)
            for motor, future in list(running.items()):
                if future in done:
                    results[motor] = future.result()
                    del running[motor]
    return results


CONEXION_CORE_S = 10     # conectar con el Core: si la red lo bloquea, no esperar el límite del kernel (~2 min)
REINTENTOS_CONEXION = 1  # solo ante errores al conectar; nunca después de enviar el pedido (duplicaría la ejecución)
PAUSA_REINTENTO_S = 2
SONDEO_S = 1.0           # cada cuánto se mira STOP y el estado de la evaluación mientras el Core ejecuta


def _cancelada(eid: str) -> bool:
    return STOP.is_set() or data.state(eid) == "cancelling"


def _pedir_al_core(url: str, token: str, espera_s: float, actual: dict) -> int:
    """POST al Core con timeout de conexión propio y otro de lectura. Devuelve el código HTTP."""
    partes = urllib.parse.urlsplit(url)
    if partes.scheme not in ("http", "https") or not partes.hostname:
        raise ValueError("Dirección del Core no válida")
    clase = http.client.HTTPSConnection if partes.scheme == "https" else http.client.HTTPConnection
    conn = clase(partes.hostname, partes.port, timeout=CONEXION_CORE_S)
    actual["conn"] = conn
    for intento in range(REINTENTOS_CONEXION + 1):
        try:
            conn.connect()
            break
        except OSError:
            conn.close()
            if intento == REINTENTOS_CONEXION or STOP.wait(PAUSA_REINTENTO_S):
                raise
    try:
        conn.sock.settimeout(espera_s)
        conn.request("POST", partes.path, body=b"", headers={"Authorization": "Bearer " + token})
        resp = conn.getresponse()
        resp.read(4096)
        return resp.status
    finally:
        conn.close()


def pedir_curls(evaluation: dict) -> None:
    """Pide al Core las pruebas curl de la evaluación. Solo el Core lee la bóveda y sale a los hosts declarados;
    el Worker no ve secretos. Sin pruebas aplicables no se abre ninguna conexión. Una falla queda como error.

    La espera se corta en segundos si la evaluación se cancela o el Worker se apaga: el pedido corre en un hilo y
    este lo vigila. Un error nunca aprueba el criterio: sin respuesta del Core las pruebas quedan en error."""
    from .curls import evaluacion
    eid = evaluation["id"]
    try:
        if not evaluacion.hay_pruebas(eid):
            return
        url = evaluation["core_url"].rstrip("/") + "/internal/curls/" + eid
        resultado: dict = {}
        actual: dict = {}

        def pedir():
            try:
                resultado["estado"] = _pedir_al_core(url, evaluation["token"], evaluacion.ESPERA_MAX_S, actual)
            except Exception as exc:  # se informa en el hilo que vigila
                resultado["error"] = exc

        hilo = threading.Thread(target=pedir, name="pedido-curls", daemon=True)
        hilo.start()
        while hilo.is_alive():
            hilo.join(SONDEO_S)
            if hilo.is_alive() and _cancelada(eid):
                print("OMEGA Worker: se deja de esperar al Core por cancelación o apagado", flush=True)
                try:
                    actual["conn"].close()
                except Exception:
                    pass
                return
        if "error" in resultado:
            raise resultado["error"]
        if resultado["estado"] == 409:  # ya corre (otro pedido) o la evaluación dejó de correr: no se toca lo que haya
            print("OMEGA Worker: el Core no ejecutó las pruebas curl (409)", flush=True)
        elif resultado["estado"] >= 400:
            raise RuntimeError("HTTP " + str(resultado["estado"]))
    except Exception as exc:
        _fallo_curls(evaluacion, eid, exc)


def _fallo_curls(evaluacion, eid: str, exc: Exception) -> None:
    print("OMEGA Worker: pruebas curl sin ejecutar:", type(exc).__name__, flush=True)
    try:
        evaluacion.registrar_fallo(eid, "No se pudo pedir la ejecución al Core (" + type(exc).__name__ + ")")
    except Exception:
        print("OMEGA Worker: no se pudo registrar el fallo de las pruebas curl", flush=True)


def evaluate(evaluation: dict) -> None:
    eid = evaluation["id"]
    kube = ejecutor()
    cred = credential_name(eid)
    created = False
    results = {}
    try:
        if data.state(eid) == "running" and not STOP.is_set():
            try:
                url = kube.core_service_url() if config.CORE_URL == config.DEFAULT_CORE_URL else config.CORE_URL
            except Exception as exc:
                print("OMEGA Worker: Service interno del Core no disponible:", type(exc).__name__, flush=True)
                data.set_state(eid, "failed", "No se pudo obtener la dirección del Service interno del Core")
                return
            evaluation = {**evaluation, "core_url": url}
        kube.create(SECRET, secret_spec(eid, evaluation["token"]))
        created = True
        results.update(run_dag(kube, evaluation))
        if data.state(eid) == "running" and not STOP.is_set():
            pedir_curls(evaluation)
        failed_cleanup = any(status == "cleanup_failed" for status in results.values())
        if data.state(eid) == "cancelling" or STOP.is_set():
            if failed_cleanup:
                data.set_state(eid, "failed",
                               "Cancelación incompleta: revisar Jobs/PVC que no confirmaron eliminación")
            else:
                data.set_state(eid, "cancelled", "Cancelación confirmada tras retirar Jobs")
        else:
            succeeded = sum(1 for status in results.values() if status == "succeeded")
            state = "succeeded" if results and succeeded == len(evaluation.get("motors", MOTOR_IMAGES)) else (
                "partial" if succeeded else "failed")
            note = ", ".join(m + ": " + results[m] for m in results)
            data.set_state(eid, state, note)
    except Exception:
        data.set_state(eid, "failed", "Fallo del controlador Kubernetes")
    finally:
        if created:
            try:
                kube.delete(SECRET, cred)
            except Exception:
                pass


def actualizar_bases(kube, tarea: dict) -> None:
    """Corre los Jobs de un pedido de Ajustes → Bases SCA. Si algo falla, el lote activo no cambia."""
    from . import bases
    pedido, motor = tarea["id"], tarea["motor"]
    estado, nota, lote = "fallida", "", bases.nuevo_lote()
    try:
        if not kube.offline_bases_ready():
            nota = "Este entorno no tiene el volumen de bases offline (PVC omega-bases-offline)"
            return
        for job in bases.jobs(pedido, motor, lote, MOTOR_IMAGES, IMAGE, NS):
            nombre = job["metadata"]["name"]
            kube.create(API, job)
            resultado = kube.wait_job(nombre, timeout=1800, cancelled=STOP.is_set)
            if resultado != "succeeded":
                detalle = kube.job_diagnostic(nombre) or kube.log_tail(nombre)
                paso = {"preparar": "preparar", "activar": "activar"}.get(nombre.rsplit("-", 1)[1], "descargar")
                nota = f"No se pudo {paso} la base ({resultado}). {detalle}".strip()
                return
        estado, nota = "lista", "Lote " + lote
    except Exception as exc:
        nota = "Fallo del Worker: " + type(exc).__name__
    finally:
        bases.terminar(pedido, estado, nota, lote if estado == "lista" else None)


def recover_stale() -> None:
    # Interrupción explícita. El runtime NO reintenta ni duplica evaluaciones tras reinicio.
    data.interrupt_tasks()
    from . import bases
    bases.interrumpir()
    with data.connect() as con:
        con.execute("UPDATE evaluations SET state='failed',note=?,updated=? "
                    "WHERE state IN ('running','cancelling')",
                    ("Worker reiniciado: revisar Jobs huérfanos antes de repetir", data.now()))


def reconcile(kube: Kubernetes) -> int:
    """Borra Jobs, PVC y Secrets de evaluaciones que ya no están activas.

    Solo actúa sobre recursos con las etiquetas de OMEGA en omega-exec y nunca sobre el PVC de estado
    (omega-system), donde vive la evidencia. Devuelve la cantidad de recursos retirados.
    """
    removed = 0
    selector = "app.kubernetes.io/part-of=omega-v2"
    jobs_pending = set()
    for collection in (API, PVC, SECRET):
        for item in kube.list(collection, selector):
            meta = item.get("metadata", {})
            labels = meta.get("labels") or {}
            eid = labels.get("omega-evaluation", "")
            name = meta.get("name", "")
            if labels.get("app.kubernetes.io/part-of") != "omega-v2" or not re.fullmatch(r"ev-[a-f0-9]{20}", eid):
                continue
            if eid in jobs_pending and collection != API:
                continue
            if data.state(eid) in ("queued", "running", "cancelling"):
                continue
            if collection == SECRET:
                names = {credential_name(eid): "credential"}
            elif collection == PVC:
                names = {volume_name(eid, motor): "workspace" for motor in CONTRACTS}
            else:
                names = {f"{volume_name(eid, motor)}-{stage}": {"scan": "scanner", "deps": "dependencias"}.get(stage, "transfer")
                         for motor in CONTRACTS for stage in ("prepare", "deps", "scan", "collect")}
            if name not in names or labels.get("omega-role") != names[name]:
                continue
            try:
                kube.delete(collection, name)
                if collection == API:
                    kube.wait_deleted(name, timeout=90)
                removed += 1
            except Exception as exc:
                if collection == API:
                    jobs_pending.add(eid)
                print("OMEGA Worker: limpieza pendiente", name, type(exc).__name__, flush=True)
    return removed


def latir() -> None:
    """Marca que el ciclo principal sigue vivo; la sonda de vida de Kubernetes lo controla."""
    try:
        config.WORKER_LATIDO.touch()
    except OSError:
        pass


def main() -> None:
    config.arrancar("worker")
    if not imagen_valida(IMAGE):
        raise SystemExit("OMEGA_IMAGE debe estar fijada por digest" if config.EJECUTOR == "kubernetes" else
                         "OMEGA_IMAGE debe tener una etiqueta fija (no latest) o un digest")
    if config.EJECUTOR == "docker":
        from .ejecutor_docker import Docker
        try:
            print("OMEGA Worker: Docker", Docker(imagenes=()).comprobar(), flush=True)
        except Exception as exc:
            raise SystemExit("OMEGA Worker: no se puede usar Docker: " + str(exc)) from None
    latir()
    data.initialize()
    recover_stale()
    reconcile(ejecutor())
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    signal.signal(signal.SIGINT, lambda *_: STOP.set())
    threads: dict[str, threading.Thread] = {}
    hilo_bases: threading.Thread | None = None
    print("OMEGA Worker: aceptando evaluaciones", flush=True)
    kube = ejecutor()
    last_reconcile = time.monotonic()
    while not STOP.is_set():
        latir()
        if time.monotonic() - last_reconcile > 300:
            last_reconcile = time.monotonic()
            try:
                reconcile(kube)
            except Exception as exc:
                print("OMEGA Worker: reconciliador falló", type(exc).__name__, flush=True)
        threads = {eid: t for eid, t in threads.items() if t.is_alive()}
        if config.EJECUTOR == "kubernetes" and not (hilo_bases and hilo_bases.is_alive()):
            from . import bases
            tarea = bases.tomar()
            if tarea:
                hilo_bases = threading.Thread(target=actualizar_bases, args=(kube, tarea), name=tarea["id"])
                hilo_bases.start()
        if len(threads) < config.WORKER_MAX_EVALUACIONES:
            row = data.claim()
            if row:
                t = threading.Thread(target=evaluate, args=(row,), name=row["id"], daemon=False)
                threads[row["id"]] = t
                t.start()
                continue
        STOP.wait(2)
    for t in [*threads.values(), *([hilo_bases] if hilo_bases else [])]:
        t.join(timeout=70)


if __name__ == "__main__":
    main()
