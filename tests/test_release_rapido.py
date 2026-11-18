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
        self.assertIn("needs.publicar.result == 'success'", job("desplegar"))

    def test_main_publica_solo_una_version_nueva_y_ya_probada(self):
        """Un push a main publica en el mismo run solo si VERSION no tiene tag y pasó todo; nunca un PR."""
        publicar, version = job("publicar"), job("version")
        self.assertIn("github.event_name == 'push' && github.ref == 'refs/heads/main'", publicar)
        self.assertIn("needs.version.outputs.publicar == 'true'", publicar)
        self.assertIn("needs.humo-servicio.result == 'success'", publicar)
        self.assertIn("needs.autoescaneo.result == 'success'", publicar)
        self.assertIn("needs.construir.outputs.digest", publicar)
        self.assertIn('git/ref/tags/v$VERSION_OMEGA', version)
        self.assertIn('grep -q "HTTP 404"', version, "solo un 404 significa que la versión es nueva")
        self.assertIn("digest=$digest", job("construir"))
        self.assertNotIn("pull_request", publicar)
        # humo: servicio solo corre si pasaron las otras dos pruebas de humo
        self.assertIn("needs: humo-escaneo", job("humo-servicio"))
        self.assertIn("needs: humo-herramientas", job("humo-escaneo"))

    def test_git_release_se_crea_solo_si_no_existe(self):
        publicar = job("publicar")
        self.assertIn('gh release view "$etiqueta"', publicar)
        self.assertIn('gh release create "$GITHUB_REF_NAME" --verify-tag', publicar)
        self.assertIn('gh release create "$etiqueta" --target "$GITHUB_SHA"', publicar)
        self.assertEqual(publicar.count("--repo \"$GITHUB_REPOSITORY\""), 3, "sin checkout, gh necesita el repo explícito")

    def test_main_no_cancela_un_despliegue_en_curso(self):
        self.assertIn("cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}", WORKFLOW)


if __name__ == "__main__":
    unittest.main()
