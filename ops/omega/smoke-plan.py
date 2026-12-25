"""Comparte la sesión local, separa tiempos y preserva los fallos de cada prueba."""
import csv
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

MOTORS = "bearer cdxgen checkov dast gitleaks grype guarddog nuget osv presidio scorecard semgrep trivy trivy-fs trufflehog zizmor".split()


def plan(profile):
    basic = dict(interfaz=20, sesion=20, api=20, red=150)
    if profile == "rapido":
        return dict(basic, gitleaks=120)
    if profile == "efimero":
        # Clúster kind (ops/omega/smoke-efimero.sh): sin Cilium no hay egress que probar (`red`) y la primera
        # evaluación incluye la bajada fría de la imagen del motor desde GHCR.
        return dict(interfaz=20, sesion=20, api=20, gitleaks=300)
    full = {**basic, **dict.fromkeys(MOTORS, 300), "agenda": 660, "sast": 560,
            "scorecard-test": 560, "inteligencia": 30, "integracion": 1900}
    if profile == "full":
        return full
    if profile not in full:
        raise ValueError("Prueba desconocida")
    return {profile: full[profile]}


def run(name, seconds):
    start = time.monotonic()
    cmd = ["timeout", "-k", "15s", str(seconds), "bash",
           str(Path(__file__).with_name("smoke-cleanbreak.sh")), name]
    log = Path(os.environ["SMOKE_DIR"]) / (name + ".log")
    with log.open("w") as out:
        code = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT).returncode
    return name, code, round(time.monotonic() - start, 1), log


def main(profile):
    checks = plan(profile)
    # Medir la integración sin competir con las evaluaciones individuales.
    combined = checks.pop("integracion", None)
    results = []
    with ThreadPoolExecutor(max_workers=3) as pool:
        for batch in (checks, {"integracion": combined} if combined else {}):
            for task in as_completed([pool.submit(run, k, v) for k, v in batch.items()]):
                name, code, elapsed, log = task.result()
                results.append((name, code, elapsed))
                print(f"::group::{name} ({elapsed}s, código {code})")
                print(log.read_text(errors="replace"))
                print("::endgroup::", flush=True)
                if code:
                    print(f"::error::{name} falló ({code}) en {elapsed}s", flush=True)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            print("| Prueba | Código | Segundos |\n|---|---|---|", file=out)
            for name, code, elapsed in results:
                print(f"| {name} | {code} | {elapsed} |", file=out)
    if os.getenv("OMEGA_E2E_TIMINGS_FILE"):
        with open(os.environ["OMEGA_E2E_TIMINGS_FILE"], "w", newline="") as out:
            csv.writer(out).writerows([("check", "exit_code", "seconds"), *results])
    return int(any(code for _, code, _ in results))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
