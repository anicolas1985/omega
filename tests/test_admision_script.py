"""test-admission.sh frente a la verificación Cosign: las imágenes de los casos positivos tienen que estar firmadas."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
REG = "ghcr.io/organizacion/omega"
BACKEND = f"{REG}/omega-backend@sha256:" + "a" * 64
# kubectl falso: `exec` corre el Python real del Core; `create` acepta los dos primeros Jobs solo si su imagen
# está firmada (como policy.sigstore.dev) y atribuye el resto de los rechazos a la política del Worker.
KUBECTL = r"""#!/usr/bin/env bash
case "$*" in
  *"create token"*) echo token ;;
  *"auth whoami"*) echo '{"status":{"userInfo":{"username":"system:serviceaccount:omega-system:omega-worker"}}}' ;;
  *"get deployment omega-core"*) printf '%s' "$BACKEND" ;;
  *"get validatingadmissionpolicy omega-worker-jobs -o"*) printf "'%s'" "$OMEGA_REGISTRY" ;;
  *" exec "*) while [[ "$1" != -- ]]; do shift; done; shift; exec "$@" ;;
  *"create --dry-run=server"*)
    imagen="$(sed -n 's/^ *image: //p')"
    echo "$imagen" >> "$REGISTRO"
    if [[ "$(wc -l < "$REGISTRO")" -gt 2 ]]; then echo "denied by omega-worker-jobs" >&2; exit 1; fi
    [[ "$imagen" == "$BACKEND" || "$imagen" == "$FIRMADA" ]] || { echo "policy.sigstore.dev: no signatures" >&2; exit 1; } ;;
esac
"""


class AdmisionConCosign(unittest.TestCase):
    def test_los_casos_positivos_usan_las_imagenes_que_corre_el_core(self):
        with tempfile.TemporaryDirectory() as tmp:
            kubectl = Path(tmp) / "kubectl"
            kubectl.write_text(KUBECTL)
            kubectl.chmod(0o755)
            env = {**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"], "KUBE_CONTEXT": "prueba",
                   "OMEGA_REGISTRY": REG, "BACKEND": BACKEND, "REGISTRO": tmp + "/registro"}
            env["FIRMADA"] = subprocess.check_output(
                ["python3", "-c", 'from omega import engines; print(engines.enabled_images()["cdxgen"])'],
                cwd=RAIZ, env=env, text=True).strip()
            r = subprocess.run(["bash", "ops/omega/test-admission.sh"], cwd=RAIZ, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("permitidos: transfer y scanner", r.stdout)


if __name__ == "__main__":
    unittest.main()
