"""Guardas del workflow: un tag no vuelve a compilar ni a ejecutar escáneres."""
import re
import unittest
from pathlib import Path


WORKFLOW = (Path(__file__).resolve().parents[1] / ".github" / "workflows" / "imagen.yml").read_text()


def job(nombre):
    pat = re.compile(r"(?ms)^  " + re.escape(nombre) + r":\n(.*?)(?=^  [\w-]+:|\Z)")
    m = pat.search(WORKFLOW)
    if not m:
        raise AssertionError("Falta job: " + nombre)
    return m.group(1)


class ReleaseRapido(unittest.TestCase):
    def test_carriles_pesados_no_corren_con_tag(self):
        for nombre in ("pruebas", "construir", "humo-herramientas",
                       "humo-escaneo", "humo-servicio", "autoescaneo"):
            with self.subTest(nombre=nombre):
                self.assertIn("!startsWith(github.ref, 'refs/tags/v')", job(nombre))

    def test_publicacion_requiere_sha_y_digest_ya_aprobados(self):
        buscar = job("previo")
        publicar = job("publicar")
        self.assertIn("--arg sha", buscar)
        self.assertIn(".head_sha == $sha", buscar)
        self.assertIn('.conclusion == "success"', buscar)
        self.assertIn('.event == "push"', buscar)
        self.assertIn('if [ "$ES_TAG" = "true" ] &&', buscar)
        self.assertIn('exit 1', buscar)
        self.assertIn("needs.previo.outputs.reusar == 'true'", publicar)
        self.assertIn("needs.previo.result == 'success'", publicar)
        self.assertIn('origen="$REGISTRO@$DIGEST"', publicar)
        self.assertNotIn('origen="$CANDIDATA"', publicar)

    def test_version_del_tag_debe_coincidir(self):
        self.assertIn('v$VERSION_OMEGA" = "$GITHUB_REF_NAME"', job("version"))

    def test_no_hay_release_extra_por_push_a_main(self):
        self.assertNotIn("head_commit.message", job("publicar"))
        self.assertNotIn("head_commit.message", job("desplegar"))
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", job("publicar"))
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", job("desplegar"))

    def test_git_release_se_crea_solo_si_no_existe(self):
        publicar = job("publicar")
        self.assertIn('gh release view "$GITHUB_REF_NAME"', publicar)
        self.assertIn('gh release create "$GITHUB_REF_NAME" --verify-tag', publicar)


if __name__ == "__main__":
    unittest.main()
