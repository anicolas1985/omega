"""Planificador DAG de motores OMEGA v2, independiente de Docker.

No reemplaza el pipeline actual: el ejecutor debe entregar exclusivamente
artefactos que haya comprobado y validado.
"""
from __future__ import annotations

import re
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Mapping

_ID = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$")
_ESTADOS = frozenset({"succeeded", "partial", "failed", "timeout", "blocked", "not_applicable", "cancelled"})


@dataclass(frozen=True)
class Tarea:
    """Unidad de planificación. No incluye comandos ni montajes arbitrarios."""
    id: str
    motor: str
    produce: tuple[str, ...] = ()
    consume: tuple[str, ...] = ()
    despues: tuple[str, ...] = ()
    exclusivo: tuple[str, ...] = ()
    bases: tuple[str, ...] = ()
    aplicable: bool = True
    prioridad: int = 0

    def __post_init__(self) -> None:
        if not _ID.fullmatch(self.id) or not _ID.fullmatch(self.motor):
            raise ValueError("identificador inválido de tarea o motor")
        for campo in ("produce", "consume", "despues", "exclusivo", "bases"):
            valores = getattr(self, campo)
            if not isinstance(valores, tuple) or len(set(valores)) != len(valores):
                raise ValueError(f"{self.id}: valores duplicados o no-tupla en {campo}")
            if not all(isinstance(x, str) and _ID.fullmatch(x) for x in valores):
                raise ValueError(f"{self.id}: identificador inválido en {campo}")
        if self.id in self.despues:
            raise ValueError(f"{self.id}: dependencia sobre sí mismo")
        if not isinstance(self.prioridad, int):
            raise ValueError("prioridad debe ser entera")


@dataclass(frozen=True)
class Resultado:
    """Los artefactos declarados aquí ya deben haber sido validados por el runner."""
    estado: str
    artefactos: Mapping[str, str] = field(default_factory=dict)
    motivo: str = ""

    def __post_init__(self) -> None:
        if self.estado not in _ESTADOS:
            raise ValueError(f"estado inválido: {self.estado}")
        if not isinstance(self.artefactos, Mapping):
            raise ValueError("artefactos deben ser un mapping")
        if any(not isinstance(k, str) or not isinstance(v, str) or not v for k, v in self.artefactos.items()):
            raise ValueError("identificador o referencia de artefacto inválida")
        if self.estado in {"failed", "timeout", "blocked", "not_applicable", "cancelled"} and self.artefactos:
            raise ValueError("un resultado no utilizable no puede publicar artefactos")


@dataclass(frozen=True)
class Evento:
    instante_utc: str
    tarea_id: str
    estado: str
    motivo: str = ""


class Plan:
    def __init__(self, tareas: list[Tarea] | tuple[Tarea, ...], entradas: tuple[str, ...] = ()) -> None:
        self.tareas = tuple(tareas)
        self.entradas = entradas
        self.por_id = {t.id: t for t in self.tareas}
        if len(self.por_id) != len(self.tareas):
            raise ValueError("identificadores de tarea duplicados")
        if len(set(entradas)) != len(entradas) or any(not _ID.fullmatch(x) for x in entradas):
            raise ValueError("entradas externas inválidas o duplicadas")
        propietarios: dict[str, str] = {}
        for tarea in self.tareas:
            for artefacto in tarea.produce:
                if artefacto in propietarios or artefacto in entradas:
                    raise ValueError(f"dos productores para {artefacto}")
                propietarios[artefacto] = tarea.id
        self.propietarios = propietarios
        self.dependencias: dict[str, frozenset[str]] = {}
        for tarea in self.tareas:
            deps = set(tarea.despues)
            if deps - self.por_id.keys():
                raise ValueError(f"{tarea.id}: dependencia inexistente")
            for artefacto in tarea.consume:
                if artefacto not in propietarios and artefacto not in entradas:
                    raise ValueError(f"{tarea.id}: insumo sin productor: {artefacto}")
                if artefacto in propietarios:
                    deps.add(propietarios[artefacto])
            if tarea.id in deps:
                raise ValueError(f"{tarea.id}: ciclo directo")
            self.dependencias[tarea.id] = frozenset(deps)
        self._validar_ciclos()

    def _validar_ciclos(self) -> None:
        visitados: set[str] = set()
        visitando: set[str] = set()

        def visitar(nombre: str) -> None:
            if nombre in visitando:
                raise ValueError(f"ciclo de dependencias en {nombre}")
            if nombre in visitados:
                return
            visitando.add(nombre)
            for dep in sorted(self.dependencias[nombre]):
                visitar(dep)
            visitando.remove(nombre)
            visitados.add(nombre)

        for nombre in sorted(self.por_id):
            visitar(nombre)


def ejecutar_plan(
    plan: Plan,
    ejecutar: Callable[[Tarea, Mapping[str, str]], Resultado],
    *,
    paralelo: int = 3,
    bases_disponibles: frozenset[str] = frozenset(),
    entradas: Mapping[str, str] | None = None,
    evento: Callable[[Evento], None] | None = None,
    cancelado: Callable[[], bool] | None = None,
) -> dict[str, Resultado]:
    """Ejecuta DAG con concurrencia y exclusión; las fallas no bloquean otras ramas.

    La implementación de ejecutar() debe invocar el motor, gestionar timeouts,
    comprobar formatos y devolver referencias solo a artefactos validados.
    """
    if paralelo < 1:
        raise ValueError("paralelo debe ser mayor o igual a 1")
    entradas = dict(entradas or {})
    if set(entradas) != set(plan.entradas) or any(not isinstance(x, str) or not x for x in entradas.values()):
        raise ValueError("entradas externas incompletas o inválidas")
    finalizados: dict[str, Resultado] = {}
    artefactos: dict[str, str] = dict(entradas)
    activos: dict[Future[Resultado], Tarea] = {}
    recursos: set[str] = set()

    def publicar(tarea: Tarea, resultado: Resultado) -> None:
        if set(resultado.artefactos) - set(tarea.produce):
            resultado = Resultado("failed", motivo="el motor publicó artefactos no declarados")
        elif resultado.estado == "succeeded" and set(resultado.artefactos) != set(tarea.produce):
            resultado = Resultado("partial", resultado.artefactos, "no produjo todos los artefactos declarados")
        finalizados[tarea.id] = resultado
        artefactos.update(resultado.artefactos)
        if evento:
            evento(Evento(datetime.now(timezone.utc).isoformat(), tarea.id, resultado.estado, resultado.motivo))

    with ThreadPoolExecutor(max_workers=paralelo) as pool:
        while len(finalizados) < len(plan.tareas):
            iniciados = {t.id for t in activos.values()}
            pendientes = sorted(
                (t for t in plan.tareas if t.id not in finalizados and t.id not in iniciados),
                key=lambda t: (-t.prioridad, t.id),
            )
            cancelacion_pedida = cancelado is not None and cancelado()
            if cancelacion_pedida:
                # No se programan tareas nuevas después de solicitar cancelar.
                # Las tareas ya activas deben terminar de forma cooperativa con el runner.
                for tarea in pendientes:
                    publicar(tarea, Resultado("cancelled", motivo="evaluación cancelada"))
            for tarea in (() if cancelacion_pedida else pendientes):
                if not plan.dependencias[tarea.id].issubset(finalizados):
                    continue
                if not tarea.aplicable:
                    publicar(tarea, Resultado("not_applicable", motivo="capacidad no aplicable"))
                elif set(tarea.bases) - bases_disponibles:
                    publicar(tarea, Resultado("blocked", motivo="base requerida no disponible"))
                elif set(tarea.consume) - artefactos.keys():
                    publicar(tarea, Resultado("blocked", motivo="artefacto requerido no disponible"))
                elif len(activos) < paralelo and not recursos.intersection(tarea.exclusivo):
                    insumos = {nombre: artefactos[nombre] for nombre in tarea.consume}
                    futuros = pool.submit(ejecutar, tarea, insumos)
                    activos[futuros] = tarea
                    recursos.update(tarea.exclusivo)
                    if evento:
                        evento(Evento(datetime.now(timezone.utc).isoformat(), tarea.id, "running"))
            if activos:
                completados, _ = wait(tuple(activos), timeout=1 if cancelado else None,
                                      return_when=FIRST_COMPLETED)
                for futuro in completados:
                    tarea = activos.pop(futuro)
                    recursos.difference_update(tarea.exclusivo)
                    try:
                        resultado = futuro.result()
                        if not isinstance(resultado, Resultado):
                            raise TypeError("resultado incorrecto")
                    except Exception:
                        # No volcar excepciones potencialmente contaminadas con secretos.
                        resultado = Resultado("failed", motivo="fallo interno del ejecutor")
                    publicar(tarea, resultado)
            elif len(finalizados) < len(plan.tareas):
                raise RuntimeError("planificador detenido sin tareas ejecutables")
    return finalizados
