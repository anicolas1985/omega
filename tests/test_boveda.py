"""Bóveda de secretos (especificación v1, §3): cifrado, escritor atómico, zero-read, metadatos, prueba y borrado."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega import boveda, config
from omega.curls import variables
from omega.errores import EntradaInvalida

HAY_AGE = shutil.which(os.environ.get("OMEGA_AGE", "age")) and shutil.which(os.environ.get("OMEGA_AGE_KEYGEN", "age-keygen"))
VALOR = "ghp_ValorSuperSecreto0123456789abcdefABCD"


@unittest.skipUnless(HAY_AGE, "age no instalado (la CI lo instala con .github/actions/opa)")
class BovedaTest(unittest.TestCase):
    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (tmp / "pvc").mkdir()
        identidad = tmp / "identidad"
        subprocess.run([boveda.AGE_KEYGEN, "-o", str(identidad)], check=True, capture_output=True)
        self.enterContext(patch.object(boveda, "DIRECTORIO", tmp / "pvc"))
        self.enterContext(patch.object(boveda, "IDENTIDAD", identidad))
        self.enterContext(patch.object(config, "ENTORNO", "desa"))
        self.auditoria = []
        self.enterContext(patch("omega.auth.audit", lambda *a: self.auditoria.append(a)))
        self.enterContext(patch.object(boveda, "referencias", lambda alias: []))
        self.tmp = tmp

    def definir(self, **kw):
        return boveda.definir("admin", {"alias": "git-corp-ro", "kind": "git_token", "value": VALOR, **kw})

    def test_archivo_cifrado_y_respuesta_sin_valor(self):
        meta = self.definir()
        crudo = (self.tmp / "pvc" / "omega-secrets.enc").read_bytes()
        self.assertNotIn(VALOR.encode(), crudo)
        self.assertTrue(crudo.startswith(b"age-encryption.org/v1"))
        self.assertEqual(set(meta), {"alias", "kind", "env", "source_match", "created_at", "rotated_at", "last_test"})
        self.assertEqual((meta["env"], meta["source_match"], meta["last_test"]), ("omega-desa", "git*", "UNVERIFIED"))
        self.assertNotIn(VALOR, json.dumps(boveda.listar()))
        self.assertFalse((self.tmp / "pvc" / "omega-secrets.enc.tmp").exists())
        self.assertEqual(self.auditoria[-1][1:3], ("boveda.CREATE", "git-corp-ro"))
        self.assertNotIn(VALOR, json.dumps(self.auditoria))

    def test_rotar_conserva_alta_y_vuelve_a_unverified(self):
        primero = self.definir()
        rotado = self.definir(value=VALOR + "X")
        self.assertEqual(rotado["created_at"], primero["created_at"])
        self.assertIsNotNone(rotado["rotated_at"])
        self.assertEqual(boveda.valor("git-corp-ro")[0], VALOR + "X")
        self.assertEqual(self.auditoria[-1][1], "boveda.ROTATE")
        with self.assertRaises(EntradaInvalida):
            self.definir(kind="api_key")

    def test_filtra_por_source_type(self):
        self.definir()
        boveda.definir("admin", {"alias": "api-pagos", "kind": "api_key", "value": "clave-api-larga"})
        self.assertEqual([s["alias"] for s in boveda.listar("github")], ["git-corp-ro"])
        self.assertEqual([s["alias"] for s in boveda.listar("curl")], ["api-pagos"])
        with self.assertRaises(EntradaInvalida):
            boveda.valor("api-pagos", "gitlab")

    def test_archivo_de_otro_entorno_no_se_usa(self):
        self.definir()
        with patch.object(config, "ENTORNO", "prod"), self.assertRaises(boveda.SinBoveda):
            boveda.listar()

    def test_prueba_por_kind(self):
        self.definir()
        with patch("omega.web.git_source.ls_remote", return_value="OK") as ls:
            self.assertEqual(boveda.probar("admin", "git-corp-ro", {"target": "https://github.com/a/b"})["last_test"], "OK")
        ls.assert_called_once_with("https://github.com/a/b", VALOR)
        self.assertEqual(self.auditoria[-1][1], "boveda.TEST_OK")
        boveda.definir("admin", {"alias": "llave", "kind": "ssh_key", "value": "no es una clave"})
        self.assertEqual(boveda.probar("admin", "llave", {})["last_test"], "FAIL")
        self.assertEqual(self.auditoria[-1][1], "boveda.TEST_FAIL")

    def test_borrar_exige_confirmacion_y_sin_referencias(self):
        self.definir()
        with self.assertRaises(EntradaInvalida):
            boveda.borrar("admin", "git-corp-ro", "otro")
        with patch.object(boveda, "referencias", lambda alias: ["prog-1"]), self.assertRaises(EntradaInvalida):
            boveda.borrar("admin", "git-corp-ro", "git-corp-ro")
        boveda.borrar("admin", "git-corp-ro", "git-corp-ro")
        self.assertEqual(boveda.listar(), [])
        self.assertEqual(self.auditoria[-1][1], "boveda.DELETE")
        with self.assertRaises(KeyError):
            boveda.borrar("admin", "git-corp-ro", "git-corp-ro")

    def test_pruebas_curl_leen_solo_alias_de_uso_curl(self):
        self.definir()
        boveda.definir("admin", {"alias": "api-pagos", "kind": "api_key", "value": "clave-api-larga"})
        secretos = variables.SecretosDeBoveda()
        self.assertEqual(secretos.obtener("api-pagos"), "clave-api-larga")
        self.assertIsNone(secretos.obtener("git-corp-ro"))
        self.assertIsNone(secretos.obtener("no-existe"))

    def test_curl_rechaza_kind_incompatible_aunque_el_source_match_sea_comodin(self):
        self.definir(source_match="*")
        boveda.definir("admin", {"alias": "generico", "kind": "generic", "value": "valor-generico"})
        secretos = variables.SecretosDeBoveda()
        self.assertIsNone(secretos.obtener("git-corp-ro"))
        self.assertEqual(secretos.obtener("generico"), "valor-generico")


class SinBovedaTest(unittest.TestCase):
    def test_sin_pvc_es_error_tecnico(self):
        with patch.object(boveda, "DIRECTORIO", Path("/no/existe")), self.assertRaises(boveda.SinBoveda):
            boveda.definir("admin", {"alias": "abc", "kind": "generic", "value": "valor-largo"})

    def test_alias_y_kind_validados(self):
        for obj in ({"alias": "A B", "kind": "generic", "value": "x"}, {"alias": "ok-1", "kind": "otro", "value": "x"}):
            with self.assertRaises(EntradaInvalida):
                boveda.definir("admin", obj)


if __name__ == "__main__":
    unittest.main()
