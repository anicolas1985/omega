"""Invariantes independientes de la foto HTTP, incluso cuando esta se regenera."""
import unittest
from unittest.mock import ANY, Mock

import rutas_muestra
from omega import api, auth


# El despacho delega estas comprobaciones a los handlers de la propia cuenta.
SESION_PROPIA = {
    ("GET", "/api/session"),
    ("POST", "/api/session/password"),
    ("POST", "/api/session/mfa/setup"),
    ("POST", "/api/session/mfa/enable"),
    ("POST", "/api/session/mfa/disable"),
}
PUBLICAS = {("GET", path) for path in (
    "/salud", "/api/version", "/", "/v2", "^/v2/.*$", "/v3", "/v3/app.js",
    "/v3/style.css", "/v3/profiles.js", "/v3/pipeline.js", "/v3/dast.js",
    "/v3/arquitectura.js", "/v3/administracion.js", "/v3/reglas.js", "/v3/diagramas.css",
    "/api/oidc/status", "/api/oidc/login", "/api/oidc/callback",
)} | {("POST", "/api/session"), ("POST", "/api/session/logout")}


def solicitud(path, usuario=None):
    # Despacho real sin socket, persistencia ni auditoría externa.
    handler = api.Handler.__new__(api.Handler)
    handler.path = path
    handler.headers = {"X-OMEGA-CSRF": "1"}
    handler._user = usuario
    handler.denegar = Mock()
    handler.fail = Mock()
    return handler


class PoliticaAccesoAPI(unittest.TestCase):
    def test_excepciones_explicitas_por_metodo_y_patron(self):
        sin_rol = {(r.metodo, getattr(r.patron, "pattern", r.patron))
                   for r in api.RUTAS if r.acceso == api.PUBLICO}
        self.assertEqual(sin_rol, PUBLICAS | SESION_PROPIA)

    def test_operaciones_propias_requieren_sesion(self):
        for metodo, path in SESION_PROPIA:
            with self.subTest(metodo=metodo, path=path):
                handler = solicitud(path)
                handler._despachar(metodo)
                handler.fail.assert_called_once_with(401, "Sesión requerida")

    def test_cambio_pendiente_bloquea_incluso_al_administrador(self):
        usuario = {"username": "admin", "must_change_password": True,
                   "permissions": auth.permissions("admin")}
        for metodo, path in rutas_muestra.MUESTRAS:
            ruta, _ = api.buscar(metodo, path)
            if not ruta or ruta.acceso in (api.PUBLICO, api.INTERNO):
                continue
            with self.subTest(metodo=metodo, path=path):
                handler = solicitud(path, usuario)
                handler._despachar(metodo)
                handler.denegar.assert_called_once_with(403, ANY, "cambio_de_clave_pendiente", "admin")

    def test_rol_sin_permiso_se_rechaza_antes_del_handler(self):
        for metodo, path in rutas_muestra.MUESTRAS:
            ruta, _ = api.buscar(metodo, path)
            if not ruta or ruta.acceso in (api.PUBLICO, api.INTERNO, api.CI_O_LEER):
                continue
            for rol in auth.ROLES:
                permisos = auth.permissions(rol)
                if ruta.acceso in permisos:
                    continue
                with self.subTest(metodo=metodo, path=path, rol=rol):
                    handler = solicitud(path, {"username": rol, "permissions": permisos})
                    handler._despachar(metodo)
                    handler.denegar.assert_called_once_with(403, ANY, "rol_sin_permiso", rol)

    def test_post_de_navegador_rechaza_otro_origen_aun_con_cabecera_csrf(self):
        for metodo, path in [("POST", p) for p in rutas_muestra.POST] + [("PATCH", p) for p in rutas_muestra.PATCH]:
            ruta, _ = api.buscar(metodo, path)
            if not ruta or ruta.acceso == api.INTERNO:
                continue
            with self.subTest(metodo=metodo, path=path):
                handler = solicitud(path)
                handler.headers.update({"Host": "core.test", "Origin": "https://otro.test"})
                handler._despachar(metodo)
                handler.denegar.assert_called_once_with(403, "Origen no autorizado", "origen")
