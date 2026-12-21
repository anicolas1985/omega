"""El secreto TOTP se guarda cifrado con age (misma identidad que la bóveda) y migra al ingresar.

Las mismas pruebas corren con un doble de age (siempre) y con age real (si está instalado).
"""
import base64
import contextlib
import importlib.util
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from omega import auth, boveda, data, totp_secreto

CLAVE = "clave-de-prueba-totp-2026"
UNIFORME = auth.MENSAJE_LOGIN

AGE_FALSO = '''#!{python}
import hashlib, sys
def dest(ruta):
    return "age1falso" + hashlib.sha256(open(ruta, "rb").read()).hexdigest()[:20]
a = sys.argv[1:]
if a[:1] == ["-y"]:
    print(dest(a[1]))
elif a[:1] == ["-r"]:
    sys.stdout.write("FALSOAGE\\n" + a[1] + "\\n" + sys.stdin.buffer.read().hex() + "\\n")
elif a[:2] == ["--decrypt", "-i"]:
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


def _cargar_rotador():
    ruta = Path(__file__).resolve().parents[1] / "ops" / "omega" / "rotar-totp.py"
    spec = importlib.util.spec_from_file_location("rotar_totp", ruta)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


class CasosTotpCifrado:
    """Casos comunes; cada subclase define qué age se usa (self.age, self.age_keygen, self.nueva_identidad)."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.raiz = Path(self.temp.name)
        self.original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS)
        self.addCleanup(lambda: (setattr(data, "ROOT", self.original[0]),
                                 setattr(auth, "BOOTSTRAP_FILE", self.original[1]),
                                 setattr(auth, "ITERATIONS", self.original[2])))
        data.ROOT = self.raiz / "datos"
        secreto_admin = self.raiz / "admin-password"
        secreto_admin.write_text("clave-inicial-de-prueba-2026\n")
        auth.BOOTSTRAP_FILE = secreto_admin
        auth.ITERATIONS = 2_000
        data.initialize()
        auth.initialize()
        auth._FALLOS_IP.clear()
        self.preparar_age()
        self.identidad = self.nueva_identidad("a")
        self.enterContext(patch.object(boveda, "IDENTIDAD", self.identidad))
        self.enterContext(patch.object(boveda, "AGE", self.age))
        self.enterContext(patch.object(boveda, "AGE_KEYGEN", self.age_keygen))
        totp_secreto._destinatarios.clear()
        self.addCleanup(totp_secreto._destinatarios.clear)
        auth.ensure_user("prueba", "ana", "lector", CLAVE)
        with data.connect() as con:
            con.execute("UPDATE users SET must_change=0")

    # --- ayudas
    def fila(self, usuario="ana"):
        with data.connect() as con:
            return con.execute("SELECT * FROM users WHERE username=?", (usuario,)).fetchone()

    def alta(self, usuario="ana"):
        """Alta completa de MFA: devuelve (secreto en claro que ve el usuario, códigos de recuperación)."""
        secreto = auth.iniciar_mfa(usuario)["secret"]
        paso = int(time.time()) // 30
        recuperacion = auth.confirmar_mfa(usuario, auth.hotp(base64.b32decode(secreto), paso))
        return secreto, recuperacion

    def codigo(self, secreto, paso_extra=0):
        return auth.hotp(base64.b32decode(secreto), int(time.time()) // 30 + paso_extra)

    def ingresar(self, codigo, usuario="ana"):
        return auth.login(usuario, CLAVE, "local", codigo)

    def poner_en_claro(self, usuario="ana"):
        """Deja al usuario como antes del cambio: MFA activo con el secreto en claro."""
        secreto = base64.b32encode(os.urandom(20)).decode()
        with data.connect() as con:
            con.execute("UPDATE users SET totp_secret=?,totp_enabled=1,totp_last=0,recovery='[]' "
                        "WHERE username=?", (secreto, usuario))
        return secreto

    # --- alta
    def test_alta_guarda_el_secreto_cifrado_y_no_en_claro(self):
        """Reproduce el defecto: antes el secreto base32 quedaba en claro en users.totp_secret."""
        secreto, _ = self.alta()
        guardado = self.fila()["totp_secret"]
        self.assertTrue(guardado.startswith(totp_secreto.PREFIJO))
        self.assertNotIn(secreto, guardado)
        for archivo in (self.raiz / "datos").glob("omega-v2.sqlite3*"):
            self.assertNotIn(secreto.encode(), archivo.read_bytes())

    def test_confirmar_el_alta_deja_el_mfa_activo_con_secreto_cifrado(self):
        self.alta()
        self.assertEqual(self.fila()["totp_enabled"], 1)
        self.assertTrue(totp_secreto.esta_cifrado(self.fila()["totp_secret"]))

    def test_el_secreto_en_claro_no_aparece_en_logs_ni_en_errores_ni_en_auditoria(self):
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida), contextlib.redirect_stderr(salida):
            secreto, _ = self.alta()
            self.ingresar(self.codigo(secreto, 1))
            with patch.object(boveda, "IDENTIDAD", self.raiz / "no-existe"):
                with self.assertRaises(auth.AuthError) as ctx:
                    self.ingresar(self.codigo(secreto, 1))
        self.assertNotIn(secreto, salida.getvalue())
        self.assertNotIn(secreto, str(ctx.exception))
        self.assertNotIn(secreto, repr(auth.audit_events()))

    # --- verificación
    def test_ingreso_con_codigo_valido_invalido_y_sin_reutilizar(self):
        secreto, _ = self.alta()
        with self.assertRaises(auth.MfaRequerida):
            self.ingresar(None)
        with self.assertRaises(auth.AuthError):
            self.ingresar("000000")
        futuro = self.codigo(secreto, 1)  # ventana +1
        self.ingresar(futuro)
        with self.assertRaises(auth.AuthError):  # anti reutilización
            self.ingresar(futuro)

    def test_ventana_de_un_paso_atras_y_no_mas(self):
        secreto, _ = self.alta()
        with patch.object(auth.time, "time", lambda: time.time_ns() / 1e9 + 300):
            with self.assertRaises(auth.AuthError):
                self.ingresar(self.codigo(secreto, -2))  # dos pasos atrás: fuera de ventana
            self.ingresar(self.codigo(secreto, -1))  # un paso atrás: dentro de la ventana

    # --- migración al ingresar
    def test_un_secreto_en_claro_se_cifra_al_ingresar_con_codigo_valido(self):
        secreto = self.poner_en_claro()
        self.assertEqual(self.fila()["totp_secret"], secreto)
        self.ingresar(self.codigo(secreto))
        guardado = self.fila()["totp_secret"]
        self.assertTrue(totp_secreto.esta_cifrado(guardado))
        self.assertNotIn(secreto, guardado)
        # Idempotente: el siguiente ingreso lee el valor cifrado y no lo reescribe.
        with patch.object(auth.time, "time", lambda: time.time_ns() / 1e9 + 90):
            self.ingresar(self.codigo(secreto))
        self.assertEqual(self.fila()["totp_secret"], guardado)

    def test_un_codigo_invalido_no_migra_nada(self):
        secreto = self.poner_en_claro()
        with self.assertRaises(auth.AuthError):
            self.ingresar("000000")
        self.assertEqual(self.fila()["totp_secret"], secreto)

    def test_si_no_se_puede_cifrar_el_ingreso_sigue_y_el_secreto_queda_como_estaba(self):
        secreto = self.poner_en_claro()
        with patch.object(totp_secreto, "cifrar", side_effect=totp_secreto.SinCifrado("x")):
            self.ingresar(self.codigo(secreto))
        self.assertEqual(self.fila()["totp_secret"], secreto)

    # --- fallar cerrado
    def test_secreto_cifrado_sin_identidad_falla_cerrado_con_el_mensaje_de_siempre(self):
        secreto, recuperacion = self.alta()
        antes = self.fila()["totp_secret"]
        with patch.object(boveda, "IDENTIDAD", self.raiz / "no-existe"):
            with self.assertRaises(auth.AuthError) as ctx:
                self.ingresar(self.codigo(secreto, 1))
        self.assertEqual(str(ctx.exception), UNIFORME)
        self.assertEqual(self.fila()["totp_secret"], antes)  # no se degrada a texto claro
        # El código de recuperación (hasheado, independiente de la identidad) es la salida del usuario.
        with patch.object(boveda, "IDENTIDAD", self.raiz / "no-existe"):
            self.ingresar(recuperacion[0])

    def test_secreto_cifrado_con_otra_identidad_falla_cerrado(self):
        secreto, _ = self.alta()
        otra = self.nueva_identidad("b")
        with patch.object(boveda, "IDENTIDAD", otra):
            with self.assertRaises(auth.AuthError) as ctx:
                self.ingresar(self.codigo(secreto, 1))
        self.assertEqual(str(ctx.exception), UNIFORME)
        self.assertTrue(totp_secreto.esta_cifrado(self.fila()["totp_secret"]))

    def test_secreto_cifrado_corrupto_falla_cerrado(self):
        secreto, _ = self.alta()
        with data.connect() as con:
            con.execute("UPDATE users SET totp_secret=? WHERE username='ana'", (totp_secreto.PREFIJO + "AAAA",))
        with self.assertRaises(auth.AuthError):
            self.ingresar(self.codigo(secreto, 1))

    def test_no_se_puede_dar_de_alta_mfa_sin_identidad_si_ya_hay_secretos_cifrados(self):
        self.alta()
        auth.ensure_user("prueba", "beto", "lector", CLAVE)
        with patch.object(boveda, "IDENTIDAD", self.raiz / "no-existe"):
            with self.assertRaises(auth.AuthError):
                auth.iniciar_mfa("beto")
        self.assertIsNone(self.fila("beto")["totp_secret"])

    # --- modo sin identidad (Docker local)
    def test_sin_identidad_y_sin_secretos_cifrados_sigue_en_claro(self):
        with patch.object(boveda, "IDENTIDAD", self.raiz / "no-existe"):
            secreto, _ = self.alta()
            self.assertEqual(self.fila()["totp_secret"], secreto)
            self.ingresar(self.codigo(secreto, 1))
            self.assertEqual(self.fila()["totp_secret"], secreto)

    # --- baja y reinicio por el administrador
    def test_la_baja_borra_el_secreto_cifrado(self):
        secreto, _ = self.alta()
        auth.desactivar_mfa("ana", CLAVE, self.codigo(secreto, 1))
        self.assertIsNone(self.fila()["totp_secret"])
        self.assertEqual(self.fila()["totp_enabled"], 0)

    def test_el_admin_puede_reiniciar_el_mfa_aunque_no_se_pueda_descifrar(self):
        self.alta()
        with patch.object(boveda, "IDENTIDAD", self.raiz / "no-existe"):
            auth.update_user("prueba", "ana", {"mfa": False})
        self.assertIsNone(self.fila()["totp_secret"])
        self.ingresar(None)  # sin MFA vuelve a entrar con la contraseña

    # --- aviso de arranque
    def avisos(self):
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            auth.revisar_cifrado_totp()
        return salida.getvalue()

    def test_aviso_de_arranque_sin_identidad_y_con_secretos_en_claro(self):
        secreto = self.poner_en_claro()
        with patch.object(boveda, "IDENTIDAD", self.raiz / "no-existe"):
            texto = self.avisos()
        self.assertIn("AVISO", texto)
        self.assertIn("CLARO", texto)
        self.assertNotIn(secreto, texto)

    def test_aviso_de_arranque_con_secretos_cifrados_y_sin_identidad_es_un_error(self):
        self.alta()
        with patch.object(boveda, "IDENTIDAD", self.raiz / "no-existe"):
            self.assertIn("ERROR", self.avisos())

    def test_arranque_con_identidad_correcta_no_avisa_de_error(self):
        self.alta()
        self.assertNotIn("ERROR", self.avisos())

    # --- rotación de la identidad
    def test_rotar_con_la_herramienta_de_ops(self):
        rotador = _cargar_rotador()
        secreto, _ = self.alta()
        nueva = self.nueva_identidad("nueva")
        antes = self.fila()["totp_secret"]
        self.assertEqual(rotador.rotar(self.identidad, nueva, aplicar=False), 1)
        self.assertEqual(self.fila()["totp_secret"], antes)  # sin --aplicar no escribe
        self.assertEqual(rotador.rotar(self.identidad, nueva, aplicar=True), 1)
        self.assertNotEqual(self.fila()["totp_secret"], antes)
        with self.assertRaises(auth.AuthError):  # con la identidad vieja ya no valida
            self.ingresar(self.codigo(secreto, 1))
        with patch.object(boveda, "IDENTIDAD", nueva):
            self.ingresar(self.codigo(secreto, 1))

    def test_rotar_con_la_identidad_equivocada_no_cambia_nada(self):
        rotador = _cargar_rotador()
        self.alta()
        antes = self.fila()["totp_secret"]
        with self.assertRaises(totp_secreto.NoDescifrable):
            rotador.rotar(self.nueva_identidad("otra"), self.nueva_identidad("nueva"), aplicar=True)
        self.assertEqual(self.fila()["totp_secret"], antes)


class DobleDeAgeTest(CasosTotpCifrado, unittest.TestCase):
    def preparar_age(self):
        carpeta = self.raiz / "bin"
        carpeta.mkdir()
        for nombre in ("age", "age-keygen"):
            ruta = carpeta / nombre
            ruta.write_text(AGE_FALSO.format(python=sys.executable))
            ruta.chmod(ruta.stat().st_mode | stat.S_IXUSR)
        self.age, self.age_keygen = str(carpeta / "age"), str(carpeta / "age-keygen")

    def nueva_identidad(self, nombre):
        ruta = self.raiz / ("identidad-" + nombre)
        ruta.write_text("AGE-SECRET-KEY-FALSA-" + nombre + "\n")
        return ruta


@unittest.skipUnless(HAY_AGE_REAL, "age no instalado")
class AgeRealTest(CasosTotpCifrado, unittest.TestCase):
    def preparar_age(self):
        self.age = os.environ.get("OMEGA_AGE", "age")
        self.age_keygen = os.environ.get("OMEGA_AGE_KEYGEN", "age-keygen")

    def nueva_identidad(self, nombre):
        ruta = self.raiz / ("identidad-" + nombre)
        subprocess.run([self.age_keygen, "-o", str(ruta)], check=True, capture_output=True)
        return ruta

    def test_el_valor_guardado_es_un_archivo_age_real(self):
        self.alta()
        crudo = base64.b64decode(self.fila()["totp_secret"][len(totp_secreto.PREFIJO):])
        self.assertTrue(crudo.startswith(b"age-encryption.org/v1"))


if __name__ == "__main__":
    unittest.main()
