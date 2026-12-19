"""Publica un diagnóstico del smoke sin volcar respuestas, comandos ni logs."""

import json
import os
import re
import sys
from pathlib import Path


def label(value):
    return value if isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", value) else "desconocido"


def main():
    status, elapsed = map(int, sys.argv[1:])
    phase = label(os.getenv("OMEGA_SMOKE_PHASE"))
    try:
        evaluation = json.load(sys.stdin)
    except ValueError:
        evaluation = {}
    if not isinstance(evaluation, dict):
        evaluation = {}

    message = f"E2E OMEGA: fase={phase}, código={status}, duración={elapsed}s"
    if evaluation:
        message += f", evaluación={label(evaluation.get('state'))}"
    print(f"::error title=E2E OMEGA::{message}" if os.getenv("GITHUB_ACTIONS") == "true" else message)

    summary = [message]
    for task in evaluation.get("tasks", []):
        duration = task.get("duration_s")
        suffix = f" ({duration:g}s)" if isinstance(duration, (int, float)) else ""
        state = label(task.get("state"))
        detail = f"{label(task.get('motor'))}/{label(task.get('stage'))}={state}{suffix}"
        execution = task.get("execution_details") or {}
        timings = execution.get("pod_seconds") or {}
        for key in ("scheduling", "startup", "running"):
            if isinstance(timings.get(key), (float, int)):
                detail += f" {key}={timings[key]:g}s"
        for cause in ("Unschedulable", "ImagePullBackOff", "ErrImagePull", "OOMKilled",
                      "DeadlineExceeded", "ContainerCreating", "PodInitializing", "CrashLoopBackOff"):
            if cause in (task.get("detail") or ""):
                detail += f" [{cause}]"
        log = execution.get("log") or ""
        if "Temporary failure in name resolution" in log:
            detail += " [error DNS]"
        summary.append(detail)
        if state not in {"succeeded", "running"}:
            print(f"::warning title=Etapa de motor::{detail}" if os.getenv("GITHUB_ACTIONS") == "true" else detail)
    if path := os.getenv("GITHUB_STEP_SUMMARY"):
        with Path(path).open("a", encoding="utf-8") as report:
            report.write("### Falló el E2E de OMEGA\n\n")
            report.writelines(f"- {entry}\n" for entry in summary)


if __name__ == "__main__":
    main()
