"""El webhook de avisos vive en la bóveda (age) y en `settings` queda solo la referencia.

Las mismas pruebas corren con un doble de age (siempre) y con age real (si está instalado).
"""
import contextlib
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega import avisos, boveda, config, data
from omega.curls import variables
from omega.errores import EntradaInvalida

URL = "https://hooks.ejemplo.test/servicios/T0K3N-secreto-del-webhook-9876"
TOKEN = "T0K3N-secreto-del-webhook-9876"
REFERENCIA = "boveda:omega-avisos-webhook"

AGE_FALSO = '''#!{python}
import hashlib, sys
def dest(ruta):
    return "age1falso" + hashlib.sha256(open(ruta, "rb").read()).hexdigest()[:20]
a = sys.argv[1:]
if a[:1] == ["-y"]:
    print(dest(a[1]))
elif a[:2] == ["--encrypt", "--recipient"]:
    sys.stdout.write("FALSOAGE\\n" + a[2] + "\\n" + sys.stdin.buffer.read().hex() + "\\n")
elif a[:2] == ["--decrypt", "--identity"]:
    try:
        _, d, cuerpo = sys.stdin.buffer.read().decode().split("\\n")[:3]
        assert d == dest(a[2])
        sys.stdout.write(bytes.fromhex(cuerpo).decode())
    except Exception:
        sys.stderr.write("no se pudo descifrar\\n")
        sys.exit(1)
else:
    sys.exit(2)
'''

HAY_AGE_REAL = bool(shutil.which(os.environ.get("OMEGA_AGE", "age"))
                    and shutil.which(os.environ.get("OMEGA_AGE_KEYGEN", "age-keygen")))


def bytes_de_la_base() -> bytes:
    """Todo lo que hay en disco de la base (archivo, WAL y SHM)."""
    return b"".join(p.read_bytes() for p in sorted(data.ROOT.glob("omega-v2.sqlite3*")))


class CasosWebhookEnBoveda:
    """Cada subclase define self.age, self.age_keygen y nueva_identidad(ruta)."""

    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tmp = tmp
        self.enterContext(patch.object(data, "ROOT", tmp / "datos"))
        data.initialize()
        avisos.initialize()
        (tmp / "pvc").mkdir()
        self.identidad = tmp / "identidad"
        self.nueva_identidad(self.identidad)
        self.enterContext(patch.object(boveda, "DIRECTORIO", tmp / "pvc"))
        self.enterContext(patch.object(boveda, "IDENTIDAD", self.identidad))
        self.enterContext(patch.object(boveda, "AGE", self.age))
        self.enterContext(patch.object(boveda, "AGE_KEYGEN", self.age_keygen))
        self.enterContext(patch.object(config, "ENTORNO", "desa"))
        self.auditoria = []
        self.enterContext(patch("omega.auth.audit", lambda *a: self.auditoria.append(a)))
        self.enterContext(patch.object(boveda, "referencias", lambda alias: []))

    def guardado(self) -> str:
        with data.connect() as con:
            fila = con.execute("SELECT value FROM settings WHERE key='avisos_webhook'").fetchone()
        return fila["value"] if fila else ""

    def poner_en_claro(self, url=URL):
        with data.connect() as con:
            con.execute("INSERT INTO settings VALUES('avisos_webhook',?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (url, data.now(), "ana"))

    def sin_bóveda(self):
        return patch.object(boveda, "DIRECTORIO", self.tmp / "no-montado")

    def test_guardar_deja_la_url_en_la_boveda_y_solo_el_alias_en_la_base(self):
        ajustes = avisos.guardar("ana", {"webhook": URL})
        self.assertEqual(self.guardado(), REFERENCIA)
        self.assertEqual((ajustes["webhook_configurado"], ajustes["webhook_host"], ajustes["en_boveda"]),
                         (True, "hooks.ejemplo.test", True))
        self.assertNotIn(TOKEN.encode(), bytes_de_la_base())
        self.assertNotIn(TOKEN.encode(), (self.tmp / "pvc" / boveda.ARCHIVO).read_bytes())
        self.assertNotIn(TOKEN, repr(self.auditoria))
        self.assertNotIn(TOKEN, repr(ajustes))
        meta = next(m for m in boveda.listar() if m["alias"] == boveda.ALIAS_AVISOS)
        self.assertEqual((meta["kind"], meta["source_match"]), ("generic", "avisos"))
        self.assertNotIn(TOKEN, repr(boveda.listar()))

    def test_envio_usa_la_url_de_la_boveda(self):
        avisos.guardar("ana", {"webhook": URL})
        eid = data.create("demo", "alta", source_name="pagos-api", branch="main")
        with data.connect() as con:
            con.execute("INSERT INTO avisos_criticos(evaluation_id,created,criticos,nuevos,prioridades) "
                        "VALUES(?,?,1,1,'{\"P0\":1,\"P1\":0,\"critica\":0}')", (eid, data.now()))
        with patch.object(avisos, "_post", return_value=200) as post:
            avisos.enviar_pendientes()
        self.assertEqual(post.call_args.args[0], URL)
        self.assertEqual(avisos.de_evaluacion(eid)["canal"], "enviado")

    def test_migra_el_valor_en_claro_y_la_url_sale_de_la_base(self):
        self.poner_en_claro()
        self.assertIn(TOKEN.encode(), bytes_de_la_base())  # El defecto: antes de migrar queda en claro.
        self.assertEqual(avisos.migrar_a_boveda(), "migrado")
        self.assertEqual(self.guardado(), REFERENCIA)
        self.assertNotIn(TOKEN.encode(), bytes_de_la_base())
        with data.connect() as con:
            fila = con.execute("SELECT updated_by FROM settings WHERE key='avisos_webhook'").fetchone()
        self.assertEqual(fila["updated_by"], "ana")  # La migración no cambia quién lo cargó.
        self.assertEqual(boveda.valor(boveda.ALIAS_AVISOS, uso="avisos")[0], URL)
        self.assertEqual(avisos.migrar_a_boveda(), "en_boveda")  # Idempotente.
        self.assertEqual(avisos.migrar_a_boveda(), "en_boveda")
        self.assertEqual(self.guardado(), REFERENCIA)

    def test_falla_a_mitad_de_la_migracion_deja_el_valor_como_estaba(self):
        self.poner_en_claro()
        with patch.object(boveda, "valor", side_effect=boveda.SinBoveda("no lee")):
            self.assertEqual(avisos.migrar_a_boveda(), "sin_boveda")
        self.assertEqual(self.guardado(), URL)
        with patch.object(boveda, "definir", side_effect=RuntimeError("corte")):
            self.assertEqual(avisos.migrar_a_boveda(), "error")
        self.assertEqual(self.guardado(), URL)
        # Un corte entre la bóveda y `settings` se resuelve al reintentar.
        with patch.object(avisos, "_fijar", side_effect=RuntimeError("corte")):
            with self.assertRaises(RuntimeError):
                avisos.migrar_a_boveda()
        self.assertEqual(self.guardado(), URL)
        self.assertEqual(avisos.migrar_a_boveda(), "migrado")
        self.assertEqual(self.guardado(), REFERENCIA)

    def test_sin_boveda_guarda_en_claro_y_el_arranque_avisa(self):
        with self.sin_bóveda(), contextlib.redirect_stderr(io.StringIO()) as err:
            ajustes = avisos.guardar("ana", {"webhook": URL})
        self.assertEqual((self.guardado(), ajustes["en_boveda"], ajustes["webhook_host"]), (URL, False, "hooks.ejemplo.test"))
        self.assertIn("CLARO", err.getvalue())
        self.assertNotIn(TOKEN, err.getvalue())
        with self.sin_bóveda(), contextlib.redirect_stdout(io.StringIO()) as out:
            avisos.revisar_arranque()
        self.assertIn("AVISO", out.getvalue())
        self.assertIn("CLARO", out.getvalue())
        self.assertNotIn(TOKEN, out.getvalue())
        self.assertEqual(self.guardado(), URL)
        with self.sin_bóveda(), patch.object(avisos, "_post", return_value=200) as post:
            self._aviso_pendiente()
            avisos.enviar_pendientes()
        self.assertEqual(post.call_args.args[0], URL)

    def _aviso_pendiente(self):
        eid = data.create("demo", "alta", source_name="pagos-api", branch="main")
        with data.connect() as con:
            con.execute("INSERT INTO avisos_criticos(evaluation_id,created,criticos,nuevos,prioridades) "
                        "VALUES(?,?,1,1,'{\"P0\":1,\"P1\":0,\"critica\":0}')", (eid, data.now()))
        return eid

    def test_arranque_con_boveda_migra_y_lo_cuenta_sin_la_url(self):
        self.poner_en_claro()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            avisos.revisar_arranque()
        self.assertIn("se pasó a la bóveda", out.getvalue())
        self.assertNotIn(TOKEN, out.getvalue())
        self.assertEqual(self.guardado(), REFERENCIA)

    def test_falla_cerrada_con_alias_y_sin_boveda(self):
        avisos.guardar("ana", {"webhook": URL})
        eid = self._aviso_pendiente()
        with self.sin_bóveda(), patch.object(avisos, "_post") as post, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            avisos.enviar_pendientes()
        post.assert_not_called()
        self.assertIn("avisos sin enviar", err.getvalue())
        self.assertNotIn(TOKEN, err.getvalue())
        self.assertEqual(avisos.de_evaluacion(eid)["canal"], "sin_canal")
        self.assertEqual(avisos.de_evaluacion(eid)["intentos"], 0)
        # Tampoco se baja a texto claro al guardar otra URL ni al migrar.
        with self.sin_bóveda(), self.assertRaises(boveda.SinBoveda):
            avisos.guardar("ana", {"webhook": "https://otro.ejemplo.test/x"})
        self.assertEqual(self.guardado(), REFERENCIA)
        with self.sin_bóveda():
            self.assertEqual(avisos.migrar_a_boveda(), "en_boveda")
            ajustes = avisos.configuracion()
        self.assertEqual((ajustes["webhook_configurado"], ajustes["webhook_host"], ajustes["en_boveda"]), (True, "", True))
        # Con la bóveda de vuelta, se envía.
        with patch.object(avisos, "_post", return_value=200) as post:
            avisos.enviar_pendientes()
        self.assertEqual(post.call_args.args[0], URL)

    def test_identidad_perdida_falla_cerrada_y_el_arranque_lo_dice(self):
        avisos.guardar("ana", {"webhook": URL})
        self.nueva_identidad(self.identidad)  # Otra identidad: la bóveda ya no se puede abrir.
        self._aviso_pendiente()
        with patch.object(avisos, "_post") as post, contextlib.redirect_stderr(io.StringIO()) as err, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            avisos.enviar_pendientes()
            avisos.revisar_arranque()
        post.assert_not_called()
        self.assertIn("ERROR", out.getvalue())
        self.assertNotIn(TOKEN, out.getvalue() + err.getvalue())
        self.assertEqual(self.guardado(), REFERENCIA)

    def test_quitar_limpia_la_boveda_y_settings(self):
        avisos.guardar("ana", {"webhook": URL})
        ajustes = avisos.guardar("ana", {"webhook": ""})
        self.assertEqual((self.guardado(), ajustes["webhook_configurado"], ajustes["en_boveda"]), ("", False, False))
        self.assertEqual([m["alias"] for m in boveda.listar()], [])
        with self.assertRaises(KeyError):
            boveda.valor(boveda.ALIAS_AVISOS, uso="avisos")

    def test_cambiar_la_url_rota_la_entrada(self):
        avisos.guardar("ana", {"webhook": URL})
        nueva = "https://hooks.ejemplo.test/otro/" + "n" * 12
        avisos.guardar("ana", {"webhook": nueva})
        self.assertEqual(boveda.valor(boveda.ALIAS_AVISOS, uso="avisos")[0], nueva)
        self.assertEqual(self.guardado(), REFERENCIA)

    def test_validaciones_siguen_vigentes(self):
        for url in ("http://hooks.ejemplo.test/x", "https://u:p@hooks.ejemplo.test/x", "https://" + "a" * 2050):
            with self.assertRaises(EntradaInvalida):
                avisos.guardar("ana", {"webhook": url})
        self.assertEqual(boveda.listar(), [])

    def test_el_alias_de_avisos_no_sirve_para_git_curl_ni_promocion(self):
        avisos.guardar("ana", {"webhook": URL})
        for tipo in (None, "github", "gitlab"):
            with self.assertRaises(EntradaInvalida):
                boveda.valor(boveda.ALIAS_AVISOS, tipo)
        self.assertIsNone(variables.SecretosDeBoveda().obtener(boveda.ALIAS_AVISOS))
        self.assertEqual([m for m in boveda.listar("github") if m["alias"] == boveda.ALIAS_AVISOS], [])
        self.assertEqual([m for m in boveda.listar("curl") if m["alias"] == boveda.ALIAS_AVISOS], [])
        from omega.web import git_source
        with self.assertRaises(EntradaInvalida):
            git_source.credencial_git("github", "org/repo", boveda.ALIAS_AVISOS)
        with self.assertRaises(EntradaInvalida):
            boveda.probar("ana", boveda.ALIAS_AVISOS, {})

    def test_la_api_de_la_boveda_no_toca_el_alias_ni_el_uso_reservado(self):
        avisos.guardar("ana", {"webhook": URL})
        with self.assertRaises(EntradaInvalida):
            boveda.definir("ana", {"alias": boveda.ALIAS_AVISOS, "kind": "generic", "value": "otro-valor-largo", "source_match": "*"})
        with self.assertRaises(EntradaInvalida):
            boveda.definir("ana", {"alias": "mio", "kind": "generic", "value": "otro-valor-largo", "source_match": "avisos"})
        with self.assertRaises(EntradaInvalida):
            boveda.borrar("ana", boveda.ALIAS_AVISOS, boveda.ALIAS_AVISOS)
        self.assertEqual(boveda.valor(boveda.ALIAS_AVISOS, uso="avisos")[0], URL)

    def test_un_comodin_de_otro_alias_no_lee_el_webhook(self):
        # Un alias «*» de uso general sigue sirviendo a git y curl; el del webhook no.
        boveda.definir("ana", {"alias": "general", "kind": "generic", "value": "valor-general-1", "source_match": "*"})
        self.assertEqual(variables.SecretosDeBoveda().obtener("general"), "valor-general-1")


class AvisosBovedaConAgeFalso(CasosWebhookEnBoveda, unittest.TestCase):
    def setUp(self):
        directorio = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for nombre in ("age", "age-keygen"):
            ruta = directorio / nombre
            ruta.write_text(AGE_FALSO.format(python=sys.executable))
            ruta.chmod(ruta.stat().st_mode | stat.S_IXUSR)
        self.age, self.age_keygen = str(directorio / "age"), str(directorio / "age-keygen")
        self.contador = 0
        super().setUp()

    def nueva_identidad(self, ruta):
        self.contador += 1
        ruta.write_text("identidad-falsa-%d\n" % self.contador + os.urandom(8).hex())


@unittest.skipUnless(HAY_AGE_REAL, "age no instalado")
class AvisosBovedaConAgeReal(CasosWebhookEnBoveda, unittest.TestCase):
    age = os.environ.get("OMEGA_AGE", "age")
    age_keygen = os.environ.get("OMEGA_AGE_KEYGEN", "age-keygen")

    def nueva_identidad(self, ruta):
        ruta.unlink(missing_ok=True)
        subprocess.run([self.age_keygen, "-o", str(ruta)], check=True, capture_output=True)


if __name__ == "__main__":
    unittest.main()
