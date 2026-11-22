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
        self.assertIn("if: ${{ false }}", job("desplegar"), "Compose legado debe estar deshabilitado")

    def test_main_solo_valida_y_no_publica_ni_despliega(self):
        publicar, version = job("publicar"), job("version")
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", publicar)
        self.assertNotIn("github.event_name == 'push' && github.ref == 'refs/heads/main'", publicar)
        self.assertNotIn("needs.construir.outputs.digest", publicar)
        self.assertNotIn("outputs.publicar", version)
        self.assertIn("if: ${{ false }}", job("desplegar"), "Compose legado debe estar deshabilitado")
        self.assertIn("digest=$digest", job("construir"))
        self.assertIn("needs: humo-escaneo", job("humo-servicio"))
        self.assertIn("needs: humo-herramientas", job("humo-escaneo"))

    def test_retiro_compose_preserva_volumen_y_verifica_argo(self):
        retiro = job("retirar-compose")
        self.assertIn("refs/heads/main", retiro)
        self.assertIn("omega-poc", retiro)
        self.assertIn("docker compose --project-directory", retiro)
        self.assertIn(" down --timeout 30", retiro)
        self.assertNotIn(" down -v", retiro)
        self.assertNotIn("volume rm", retiro)

    def test_git_release_se_crea_solo_si_no_existe(self):
        publicar = job("publicar")
        self.assertIn('gh release view "$etiqueta"', publicar)
        self.assertIn('gh release create "$GITHUB_REF_NAME" --verify-tag', publicar)
        self.assertEqual(publicar.count("--repo \"$GITHUB_REPOSITORY\""), 2, "sin checkout, gh necesita el repo explícito")

    def test_main_no_cancela_un_despliegue_en_curso(self):
        self.assertIn("cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}", WORKFLOW)


if __name__ == "__main__":
    unittest.main()
