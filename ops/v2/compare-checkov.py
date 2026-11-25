"""Compare the deployed Checkov recipe and one signed upstream image on synthetic inputs."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from omega_v2 import engines
from omega_v2.transfer import checkov_artifact


def verify_candidate(image):
    if not re.fullmatch(r"ghcr.io/bridgecrewio/checkov@sha256:[0-9a-f]{64}", image):
        raise ValueError("Se requiere un digest de ghcr.io/bridgecrewio/checkov")
    identity = [
        "--certificate-identity-regexp",
        r"^https://github\.com/bridgecrewio/(checkov/\.github/workflows/build\.yml|gha-reusable-workflows/\.github/workflows/publish-image\.yaml)@refs/(heads/main|tags/[^/]+)$",
        "--certificate-github-workflow-repository", "bridgecrewio/checkov",
        "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
    ]
    subprocess.run(["cosign", "verify", *identity, image], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["cosign", "verify-attestation", "--type", "cyclonedx", *identity, image],
                   check=True, stdout=subprocess.DEVNULL)


def run(image, source, out, framework, rule):
    out.mkdir(mode=0o700)
    # The scanner uses the same non-root UID and output mount as the real job.
    out.chmod(0o777)
    executable, *args = engines.scan_command("checkov", ["checkov-" + framework])
    subprocess.run([
        "docker", "run", "--rm", "--network=none", "--read-only", "--user=10001:10001",
        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m", "--env", "HOME=/tmp",
        "--volume", f"{source}:/repo:ro", "--volume", f"{out}:/salida:rw",
        "--entrypoint", executable, image, *args, "--check", rule,
    ], check=True, timeout=240)
    raw = out / "checkov.raw.json"
    if raw.is_symlink() or not raw.is_file() or raw.stat().st_size > 10 * 1024 * 1024:
        raise ValueError("Evidencia ausente o inválida")
    payload = json.loads(raw.read_bytes())
    normalized = checkov_artifact(payload)
    reports = payload if isinstance(payload, list) else [payload]
    passed = sorted(item["check_id"] for report in reports for item in report["results"]["passed_checks"])
    findings = sorted((f["rule"], f["path"], f["line"]) for f in normalized["findings"])
    return passed, findings


def main(candidate):
    verify_candidate(candidate)
    current = engines.enabled_images()["checkov"]
    rule = "CKV_DOCKER_3"
    print(json.dumps({"actual": current, "candidata": candidate}), flush=True)
    for name, user, should_fail in [("hallazgo", "", True), ("limpio", "USER 10001\n", False)]:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "repo"
            source.mkdir()
            (source / "Dockerfile").write_text("FROM scratch\n" + user + 'CMD ["/app"]\n')
            baseline = run(current, source, root / "actual", "dockerfile", rule)
            observed = run(candidate, source, root / "candidata", "dockerfile", rule)
            passed, findings = observed
            if observed != baseline or (should_fail and not any(f[0] == rule for f in findings)):
                raise ValueError("Diferencia de cobertura o resultado inesperado en " + name)
            if not should_fail and (rule not in passed or findings):
                raise ValueError("El caso limpio requiere evidencia explícita de evaluación")
            print(name + ": equivalencia comprobada", flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
