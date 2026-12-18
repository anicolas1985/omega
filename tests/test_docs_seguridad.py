"""La documentación de seguridad solo cita archivos que existen y los workflows de la cadena de suministro cumplen las reglas del repo."""
import re
import unittest
from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parents[1]
DOCS = sorted((RAIZ / "docs" / "seguridad").glob("*.md")) + [RAIZ / "SECURITY.md"]
RUTA = re.compile(r"`((?:omega|tests|ops|infra|docs|docker|motores|\.github)/[\w./-]+)(?:`|\s)")
ENLACE = re.compile(r"\]\(((?!https?:|#)[^)#]+)(?:#[^)]*)?\)")


class DocsSeguridad(unittest.TestCase):
    def test_hay_documentos(self):
        nombres = {p.name for p in DOCS}
        for n in ("README.md", "asvs-l2.md", "owasp-top-10-2025.md", "nist-csf-2.0.md", "alertas-siem.md", "SECURITY.md"):
            self.assertIn(n, nombres)

    def test_rutas_citadas_existen(self):
        faltan = []
        for doc in DOCS:
            for ruta in RUTA.findall(doc.read_text(encoding="utf-8")):
                if not (RAIZ / ruta).exists():
                    faltan.append(f"{doc.name}: {ruta}")
        self.assertEqual(faltan, [])

    def test_enlaces_relativos_existen(self):
        faltan = []
        for doc in DOCS + [RAIZ / "README.md", RAIZ / "docker" / "README.md"]:
            for destino in ENLACE.findall(doc.read_text(encoding="utf-8")):
                if not (doc.parent / destino).resolve().exists():
                    faltan.append(f"{doc.name}: {destino}")
        self.assertEqual(faltan, [])

    def test_readme_enlaza_la_seguridad(self):
        texto = (RAIZ / "README.md").read_text(encoding="utf-8")
        self.assertIn("docs/seguridad/README.md", texto)
        self.assertIn("SECURITY.md", texto)

    def test_dependabot_cubre_actions_y_docker_raiz(self):
        cfg = yaml.safe_load((RAIZ / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
        pares = {(u["package-ecosystem"], u["directory"]) for u in cfg["updates"]}
        self.assertIn(("github-actions", "/"), pares)
        self.assertIn(("docker", "/"), pares)
        for eco, directorio in pares:
            if eco == "docker":
                self.assertTrue((RAIZ / directorio.lstrip("/") / "Dockerfile").exists(), directorio)

    def test_escaneo_de_cadena_en_ci_con_acciones_fijadas(self):
        texto = (RAIZ / ".github" / "workflows" / "omega-ci-cd.yml").read_text(encoding="utf-8")
        cfg = yaml.safe_load(texto)
        pasos = [paso for trabajo in cfg["jobs"].values() for paso in trabajo.get("steps", [])]
        self.assertTrue(any("omega-v2-backend" in p.get("name", "") and "Swagger" in p.get("name", "") for p in pasos))
        self.assertIn("permissions", cfg["jobs"]["probar"])
        self.assertIn("self-hosted", cfg["jobs"]["cadena"]["runs-on"])
        for usa in re.findall(r"uses:\s*(\S+)", texto):
            if usa.startswith("./"):
                self.assertTrue((RAIZ / usa / "action.yml").exists(), usa)
                continue
            self.assertRegex(usa, r"@[0-9a-f]{40}$", usa)


if __name__ == "__main__":
    unittest.main()
