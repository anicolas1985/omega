"""Variables, secretos, extracciones y ejecutor de pruebas de varios pasos."""
import base64
import copy
import itertools
import json
import unittest

from omega.curls import cliente
from omega.curls import limites as L
from omega.curls import variables as V
from omega.curls.cliente import Respuesta

from curls_servidor import CLAVE, SESION, TOKEN, ServidorBase


def respuesta(cuerpo=b"", cabeceras=(), url="http://a/x?id=77"):
    return Respuesta(estado=200, razon="OK", cabeceras=list(cabeceras), cuerpo=cuerpo, truncado=False, url_final=url)


class ContextoTest(unittest.TestCase):
    def test_sustitucion_de_una_sola_pasada(self):
        ctx = V.Contexto({"a": "${b}", "b": "valor"})
        self.assertEqual(ctx.sustituir("x ${a} y ${b}"), "x ${b} y valor")

    def test_variable_indefinida_y_secreto_sin_cargar_fallan_claro(self):
        ctx = V.Contexto({}, V.SecretosEnMemoria({"xx": "1234"}))
        with self.assertRaises(V.ErrorVariable) as e:
            ctx.sustituir("${nada}")
        self.assertIn("«nada» no está definida", str(e.exception))
        with self.assertRaises(V.ErrorVariable) as e:
            ctx.sustituir("${SECRETO:otro}")
        self.assertIn("«otro» no existe en la bóveda", str(e.exception))
        self.assertEqual(ctx.sustituir("${SECRETO:xx}"), "1234")

    def test_el_secreto_sustituido_queda_registrado_para_tapar(self):
        ctx = V.Contexto({}, V.SecretosEnMemoria({"clave": "Clave-Larga-1234"}))
        ctx.sustituir("a=${SECRETO:clave}")
        self.assertNotIn("Clave-Larga", ctx.enmascarador.texto("dato Clave-Larga-1234"))

    def test_limites_de_valor_total_y_cantidad(self):
        ctx = V.Contexto()
        with self.assertRaises(V.ErrorVariable):
            ctx.definir("a", "x" * (V.MAX_VALOR + 1), False)
        for i in range(16):
            ctx.definir(f"v{i}", "x" * V.MAX_VALOR, False)
        with self.assertRaises(V.ErrorVariable):
            ctx.definir("otra", "x", False)
        chico = V.Contexto()
        for i in range(V.MAX_VARIABLES):
            chico.definir(f"v{i}", "1", False)
        with self.assertRaises(V.ErrorVariable):
            chico.definir("sobra", "1", False)

    def test_sustituir_si_puede_deja_las_marcas(self):
        ctx = V.Contexto({"a": "1"})
        self.assertEqual(ctx.sustituir_si_puede("${a} ${b} ${SECRETO:c}"), "1 ${b} ${SECRETO:c}")

    def test_alias_de_la_boveda_con_guion_y_punto_se_resuelven(self):
        from omega import boveda
        from omega.curls import marcadores
        self.assertEqual(marcadores.ALIAS_SECRETO, boveda.ALIAS.pattern)
        ctx = V.Contexto({}, V.SecretosEnMemoria({"api-key.prod": "valor-1234", "0token": "otro-5678"}))
        self.assertEqual(ctx.sustituir("a=${SECRETO:api-key.prod}&b=${SECRETO:0token}"), "a=valor-1234&b=otro-5678")
        self.assertEqual(V.secretos_usados("${SECRETO:api-key.prod} ${x}"), {"api-key.prod"})
        self.assertEqual(V.usadas("${SECRETO:api-key.prod} ${x}"), {"x"})

    def test_una_variable_comun_no_acepta_guion(self):
        ctx = V.Contexto({"a": "1"})
        self.assertEqual(ctx.sustituir_si_puede("${a-b}"), "${a-b}")


class ExtraccionTest(unittest.TestCase):
    def test_json_regex_cabecera_y_cookie(self):
        r = respuesta(b'{"data": {"token": "abc", "n": 5, "lista": [1, 2]}, "expira": "2030"}',
                      [("Set-Cookie", "sid=ses-1; Path=/"), ("Set-Cookie", "otra=2"), ("X-Req", "req-ff01"),
                       ("X-Dos", "a"), ("X-Dos", "b")])
        e = V.extraer
        self.assertEqual(e({"desde": "json", "ruta": "$.data.token"}, r), "abc")
        self.assertEqual(e({"desde": "json", "ruta": "$.data.n"}, r), "5")
        self.assertEqual(e({"desde": "json", "ruta": "$.data.lista"}, r), "[1, 2]")
        self.assertIsNone(e({"desde": "json", "ruta": "$.nada"}, r))
        self.assertEqual(e({"desde": "regex", "patron": r'"expira":\s*"([^"]+)"'}, r), "2030")
        self.assertEqual(e({"desde": "regex", "patron": r"n\":\s*\d"}, r), 'n": 5')
        self.assertEqual(e({"desde": "regex", "patron": r"(?P<y>\d{4})", "grupo": "y"}, r), "2030")
        self.assertEqual(e({"desde": "regex", "patron": r"id=(\d+)", "sobre": "url"}, r), "77")
        self.assertEqual(e({"desde": "regex", "patron": r"X-Req: (\S+)", "sobre": "cabeceras"}, r), "req-ff01")
        self.assertEqual(e({"desde": "cabecera", "nombre": "x-req", "regex": r"^req-([0-9a-f]+)$"}, r), "ff01")
        self.assertEqual(e({"desde": "cabecera", "nombre": "X-Dos"}, r), "b")
        self.assertEqual(e({"desde": "cabecera", "nombre": "X-Dos", "todas": True}, r), "a, b")
        self.assertIsNone(e({"desde": "cabecera", "nombre": "X-No"}, r))
        self.assertEqual(e({"desde": "cookie", "nombre": "sid"}, r), "ses-1")
        self.assertIsNone(e({"desde": "cookie", "nombre": "nada"}, r))

    def test_errores(self):
        with self.assertRaises(V.ErrorExtraccion):
            V.extraer({"desde": "json", "ruta": "$.a"}, respuesta(b"no es json"))
        with self.assertRaises(V.ErrorExtraccion):
            V.extraer({"desde": "regex", "patron": "(a)", "grupo": 4}, respuesta(b"a"))
        with self.assertRaises(V.ErrorExtraccion):
            V.extraer({"desde": "regex", "patron": "(a+)+$"}, respuesta(b"a"))

    def test_validacion(self):
        ok = {"desde": "json", "ruta": "$.a", "como": "x"}
        self.assertEqual(V.validar_extraccion(ok, "e"), [])
        for malo in ({"desde": "json", "ruta": "a", "como": "x"}, {"desde": "json", "ruta": "$.a", "como": "X"},
                     {"desde": "json", "ruta": "$.a", "como": "x", "otra": 1},
                     {"desde": "regex", "patron": "(a+)+", "como": "x"},
                     {"desde": "cookie", "como": "x"}, {"desde": "magia", "como": "x"},
                     {"desde": "json", "ruta": "$.a", "como": "x", "secreto": "si"}):
            self.assertTrue(V.validar_extraccion(malo, "e"), malo)


def prueba_ciclo(host):
    return {
        "version": 1, "nombre": "Ciclo de sesión", "hosts_permitidos": [host], "severidad": "alta",
        "variables": {"usuario": "ana@ejemplo.com"},
        "pasos": [
            {"id": "login",
             "curl": "curl -sS -X POST http://%s/login -H 'Content-Type: application/json' "
                     "-d '{\"usuario\":\"${usuario}\",\"clave\":\"${SECRETO:login_clave}\"}'" % host,
             "extraer": [{"desde": "json", "ruta": "$.data.token", "como": "token"},
                         {"desde": "cookie", "nombre": "sid", "como": "sesion"},
                         {"desde": "cabecera", "nombre": "X-Request-Id", "regex": "^req-([0-9a-f]+)$",
                          "como": "peticion", "secreto": False},
                         {"desde": "regex", "patron": "\"expira\":\\s*\"([^\"]+)\"", "como": "expira",
                          "secreto": False}],
             "criterio": {"tipo": "todas", "de": [
                 {"tipo": "estado", "igual": 200, "descripcion": "El login responde 200"},
                 {"tipo": "json", "ruta": "$.data.token", "es": "cadena", "descripcion": "Devuelve un token"},
                 {"tipo": "cabecera_valor", "nombre": "Set-Cookie", "contiene": "HttpOnly"},
                 {"tipo": "tiempo_maximo", "ms": 5000}]},
             "continuar_si_falla": "abortar"},
            {"id": "perfil",
             "curl": "curl -sS http://%s/perfil -H 'Authorization: Bearer ${token}' -b 'sid=${sesion}'" % host,
             "criterio": {"tipo": "todas", "de": [
                 {"tipo": "estado", "clase": "2xx"},
                 {"tipo": "json", "ruta": "$.usuario.email", "igual": "${usuario}"},
                 {"tipo": "cuerpo", "no_contiene": "password"},
                 {"tipo": "cabecera_ausente", "nombre": "X-Powered-By"}]}},
            {"id": "logout", "curl": "curl -sS -X POST http://%s/logout -H 'Authorization: Bearer ${token}'" % host,
             "criterio": {"tipo": "estado", "en": [200, 204]}, "limpieza": True},
            {"id": "token_revocado", "curl": "curl -sS http://%s/perfil -H 'Authorization: Bearer ${token}'" % host,
             "criterio": {"tipo": "estado", "en": [401, 403], "descripcion": "El token revocado ya no sirve"}},
        ]}


class EjecutorTest(ServidorBase):
    def correr(self, prueba, secretos=None, **kw):
        return V.ejecutar_prueba(prueba, secretos={"login_clave": CLAVE} if secretos is None else secretos, **kw)

    def test_la_credencial_basic_devuelta_por_el_servidor_sale_tapada(self):
        prueba = {"version": 1, "nombre": "Basic", "hosts_permitidos": [self.host],
                  "pasos": [{"id": "uno", "curl": "curl -sS -u ana:${SECRETO:login_clave} http://%s/basic" % self.host,
                             "criterio": {"tipo": "estado", "igual": 200}}]}
        r = self.correr(prueba)
        derivada = base64.b64encode(f"ana:{CLAVE}".encode()).decode()
        self.assertEqual(r["pasos"][0]["estado"], "cumplida")
        crudo = json.dumps(r, ensure_ascii=False)
        self.assertNotIn(derivada, crudo)
        self.assertNotIn(derivada.rstrip("="), crudo)
        self.assertNotIn(CLAVE, crudo)

    def test_ciclo_login_token_endpoint_logout(self):
        r = self.correr(prueba_ciclo(self.host))
        self.assertEqual([(p["id"], p["estado"]) for p in r["pasos"]],
                         [("login", "cumplida"), ("perfil", "cumplida"), ("logout", "cumplida"),
                          ("token_revocado", "cumplida")], r)
        self.assertEqual(r["estado"], "cumplida")
        self.assertEqual(r["pasos"][0]["extraidas"], ["token", "sesion", "peticion", "expira"])
        self.assertEqual(r["pasos"][1]["http_estado"], 200)
        self.assertEqual(r["pasos"][3]["http_estado"], 401)
        self.assertEqual(self.servidor.estado["peticiones"], ["/login", "/perfil", "/logout", "/perfil"])

    def test_token_extraido_y_secretos_no_aparecen_en_ninguna_salida(self):
        r = self.correr(prueba_ciclo(self.host))
        crudo = json.dumps(r, ensure_ascii=False)
        for secreto in (TOKEN, SESION, CLAVE):
            self.assertNotIn(secreto, crudo)
        perfil = r["pasos"][1]["evidencia"]["pedido"]
        self.assertIn(["Authorization", "Bearer ********"], perfil["cabeceras"])
        self.assertIn(["Cookie", "sid=********"], perfil["cabeceras"])
        login = r["pasos"][0]["evidencia"]
        self.assertNotIn(CLAVE, login["pedido"]["cuerpo"])
        self.assertIn("********", login["respuesta"]["cuerpo"])
        # lo no secreto se ve
        self.assertIn("ana@ejemplo.com", login["pedido"]["cuerpo"])
        self.assertIn(["X-Request-Id", "req-abc123"], login["respuesta"]["cabeceras"])

    def test_secreto_sin_cargar_falla_claro_y_sin_enviar(self):
        r = self.correr(prueba_ciclo(self.host), secretos={})
        self.assertEqual(r["estado"], "error")
        self.assertIn("«login_clave» no existe en la bóveda", r["pasos"][0]["motivo"])
        self.assertEqual(self.servidor.estado.get("peticiones", []), [])

    def test_alias_con_guion_inexistente_es_error_y_no_manda_el_marcador(self):
        prueba = {"version": 1, "nombre": "Alias", "hosts_permitidos": [self.host],
                  "pasos": [{"id": "uno", "curl": "curl -sS -H 'X-Clave: ${SECRETO:alias-guion}' http://%s/eco" % self.host,
                             "criterio": {"tipo": "estado", "igual": 200}}]}
        r = self.correr(prueba, secretos={})
        self.assertEqual(r["estado"], "error", r)
        self.assertIn("«alias-guion» no existe en la bóveda", r["pasos"][0]["motivo"])
        self.assertEqual(self.servidor.estado.get("peticiones", []), [])

    def test_alias_con_guion_y_punto_existente_se_envia_resuelto(self):
        for alias in ("alias-guion", "alias.punto"):
            prueba = {"version": 1, "nombre": "Alias", "hosts_permitidos": [self.host],
                      "pasos": [{"id": "uno", "curl": "curl -sS -H 'X-Clave: ${SECRETO:%s}' http://%s/eco" % (alias, self.host),
                                 "criterio": {"tipo": "cuerpo", "contiene": "valor-real-9876"}}]}
            r = self.correr(prueba, secretos={alias: "valor-real-9876"})
            self.assertEqual(r["estado"], "cumplida", r)  # el servidor recibió el valor y no el marcador
            self.assertNotIn("valor-real-9876", json.dumps(r))

    def test_marcador_mal_formado_se_rechaza_al_validar(self):
        base = {"version": 1, "nombre": "Mal", "hosts_permitidos": ["h.test"],
                "pasos": [{"id": "uno", "curl": "curl -H 'X: ${SECRETO:Mal Escrito}' https://h.test/"}]}
        errores = V.validar_prueba(base)
        self.assertTrue(any("Marcador no válido" in e and "${SECRETO:Mal Escrito}" in e for e in errores), errores)
        base["pasos"][0]["curl"] = "curl -H 'X: ${a-b}' https://h.test/"
        self.assertTrue(any("Marcador no válido" in e for e in V.validar_prueba(base)))
        base["pasos"][0]["curl"] = "curl -H 'X: ${SECRETO:sin-cierre' https://h.test/"
        self.assertTrue(any("Marcador no válido" in e for e in V.validar_prueba(base)))
        base["pasos"][0]["curl"] = "curl https://h.test/"
        base["pasos"][0]["criterio"] = {"tipo": "cuerpo", "contiene": "${SECRETO:Mal}"}
        self.assertTrue(any("criterio" in e and "Marcador no válido" in e for e in V.validar_prueba(base)))

    def test_login_con_clave_mala_omite_los_dependientes(self):
        prueba = prueba_ciclo(self.host)
        prueba["pasos"][0]["continuar_si_falla"] = "omitir"
        r = self.correr(prueba, secretos={"login_clave": "mala-clave"})
        estados = {p["id"]: p["estado"] for p in r["pasos"]}
        self.assertEqual(estados, {"login": "error", "perfil": "omitido", "logout": "omitido",
                                   "token_revocado": "omitido"}, r)
        self.assertIn("Depende de «sesion», «token»", r["pasos"][1]["motivo"])
        self.assertEqual(self.servidor.estado["peticiones"], ["/login"])

    def test_omitir_es_el_defecto_y_los_independientes_corren(self):
        prueba = prueba_ciclo(self.host)
        del prueba["pasos"][0]["continuar_si_falla"]
        prueba["pasos"].append({"id": "publico", "curl": f"curl http://{self.host}/json",
                                "criterio": {"tipo": "estado", "igual": 200}})
        prueba["pasos"][3].pop("limpieza", None)
        r = self.correr(prueba, secretos={"login_clave": "mala"})
        self.assertEqual({p["id"]: p["estado"] for p in r["pasos"]}["publico"], "cumplida")
        self.assertEqual(r["estado"], "error")

    def test_abortar_corta_todo_salvo_la_limpieza_independiente(self):
        prueba = prueba_ciclo(self.host)
        prueba["pasos"][0]["continuar_si_falla"] = "abortar"
        prueba["pasos"].append({"id": "independiente", "curl": f"curl http://{self.host}/json"})
        prueba["pasos"].append({"id": "cierre", "curl": f"curl -X POST http://{self.host}/logout -H 'X-A: 1'",
                                "limpieza": True})
        r = self.correr(prueba, secretos={"login_clave": "mala"})
        estados = {p["id"]: p["estado"] for p in r["pasos"]}
        self.assertEqual(estados["independiente"], "omitido")
        self.assertIn("abortó", [p for p in r["pasos"] if p["id"] == "independiente"][0]["motivo"])
        self.assertEqual(estados["cierre"], "cumplida")
        self.assertEqual(estados["logout"], "omitido")  # limpieza que depende de un token que no existe

    def test_continuar_ejecuta_y_los_dependientes_fallan_por_variable_indefinida(self):
        prueba = prueba_ciclo(self.host)
        prueba["pasos"][0]["continuar_si_falla"] = "continuar"
        r = self.correr(prueba, secretos={"login_clave": "mala"})
        perfil = r["pasos"][1]
        self.assertEqual(perfil["estado"], "error")
        self.assertIn("«token» no está definida", perfil["motivo"])
        self.assertEqual(self.servidor.estado["peticiones"], ["/login"])

    def test_criterio_incumplido_da_incumplida_con_el_motivo(self):
        prueba = prueba_ciclo(self.host)
        prueba["pasos"][1]["criterio"] = {"tipo": "json", "ruta": "$.usuario.email", "igual": "otra@x.com",
                                          "descripcion": "El email es el esperado"}
        r = self.correr(prueba)
        perfil = r["pasos"][1]
        self.assertEqual(perfil["estado"], "incumplida")
        self.assertEqual(r["estado"], "incumplida")
        self.assertEqual(perfil["aserciones"]["obtenido"], '"ana@ejemplo.com"')
        self.assertIn("No se cumplió el criterio", perfil["motivo"])

    def test_extraccion_opcional_y_requerida(self):
        prueba = prueba_ciclo(self.host)
        prueba["pasos"][0]["extraer"].append({"desde": "cookie", "nombre": "no_esta", "como": "nada",
                                              "requerida": False})
        self.assertEqual(self.correr(prueba)["estado"], "cumplida")
        self.servidor.estado.clear()
        prueba["pasos"][0]["extraer"][-1]["requerida"] = True
        r = self.correr(prueba)
        self.assertEqual(r["pasos"][0]["estado"], "error")
        self.assertIn("«nada»", r["pasos"][0]["motivo"])

    def test_host_no_permitido_es_error_y_no_envia(self):
        prueba = prueba_ciclo(self.host)
        prueba["hosts_permitidos"] = ["otro.ejemplo.com"]
        r = self.correr(prueba)
        self.assertEqual(r["pasos"][0]["estado"], "error")
        self.assertEqual(self.servidor.estado.get("peticiones", []), [])

    def test_tiempo_total_de_la_prueba(self):
        reloj = itertools.count(0, L.PRUEBA_MAX_S // 2 + 5)
        r = self.correr(prueba_ciclo(self.host), reloj=lambda: next(reloj))
        self.assertEqual(r["estado"], "error")
        self.assertTrue(any("tiempo total" in p["motivo"] for p in r["pasos"]))

    def test_cliente_inyectado_y_resultado_sin_efectos_en_la_prueba(self):
        prueba = prueba_ciclo(self.host)
        copia = copy.deepcopy(prueba)
        llamadas = []

        def falso(pedido, hosts, **kw):
            llamadas.append(pedido["url"])
            return cliente.ejecutar(pedido, hosts, **kw)
        self.correr(prueba, ejecutar_pedido=falso)
        self.assertEqual(len(llamadas), 4)
        self.assertEqual(prueba, copia)

    def test_no_hay_conexiones_si_la_prueba_es_invalida(self):
        prueba = prueba_ciclo(self.host)
        prueba["pasos"][1]["curl"] = prueba["pasos"][1]["curl"].replace("${token}", "${nuevo}")
        with self.assertRaises(V.ErrorPrueba) as e:
            self.correr(prueba)
        self.assertIn("pasos[1]: la variable «nuevo» no está definida", str(e.exception))
        self.assertEqual(self.servidor.estado.get("peticiones", []), [])

    def test_valor_extraido_con_marca_no_se_reinterpreta(self):
        prueba = prueba_ciclo(self.host)
        prueba["pasos"] = [
            {"id": "a", "curl": f"curl http://{self.host}/json",
             "extraer": [{"desde": "regex", "patron": r'"texto": "([^"]+)"', "como": "raro", "secreto": False}]},
            {"id": "b", "curl": f"curl -X POST http://{self.host}/eco -d 'v=${{raro}}'",
             "criterio": {"tipo": "cuerpo", "contiene": "Hola mundo"}}]
        r = self.correr(prueba)
        self.assertEqual(r["estado"], "cumplida", r)


class ValidacionPruebaTest(unittest.TestCase):
    def base(self):
        return prueba_ciclo("api.ejemplo.com")

    def test_el_ejemplo_del_diseno_es_valido(self):
        self.assertEqual(V.validar_prueba(self.base()), [])

    def test_claves_versiones_y_limites(self):
        for cambio in ({"version": 2}, {"extra": 1}, {"nombre": ""}, {"hosts_permitidos": []},
                       {"severidad": "grave"}, {"variables": {"Mal": "x"}}, {"pasos": []},
                       {"pasos": [{"id": f"p{i}", "curl": "curl http://api.ejemplo.com/"} for i in range(V.MAX_PASOS + 1)]}):
            p = {**self.base(), **cambio}
            self.assertTrue(V.validar_prueba(p), cambio)

    def test_host_propio_tiene_que_estar_declarado(self):
        p = self.base()
        p["pasos"][0]["curl"] = "curl -H 'Host: interno.ejemplo.com' https://api.ejemplo.com/"
        self.assertTrue(any("cabecera Host «interno.ejemplo.com»" in e for e in V.validar_prueba(p)))
        p["hosts_permitidos"].append("interno.ejemplo.com")
        self.assertFalse(any("cabecera Host" in e for e in V.validar_prueba(p)))

    def test_pasos(self):
        p = self.base()
        p["pasos"][1]["id"] = "login"
        self.assertTrue(any("repetido" in e for e in V.validar_prueba(p)))
        p = self.base()
        p["pasos"][0]["continuar_si_falla"] = "siempre"
        self.assertTrue(V.validar_prueba(p))
        p = self.base()
        p["pasos"][0]["curl"] = "curl http://api.ejemplo.com/ -o /tmp/x"
        self.assertTrue(any("pasos[0].curl" in e for e in V.validar_prueba(p)))
        p = self.base()
        p["pasos"][0]["curl"] = "curl http://a.com/\ncurl http://b.com/"
        self.assertTrue(any("un solo comando" in e for e in V.validar_prueba(p)))
        p = self.base()
        p["pasos"][0]["extraer"] = [{"desde": "json", "ruta": "$.a", "como": "usuario"}]
        self.assertTrue(any("ya existe" in e for e in V.validar_prueba(p)))
        p = self.base()
        p["pasos"][0]["extraer"] = [{"desde": "json", "ruta": "$.a", "como": f"v{i}"} for i in range(V.MAX_EXTRACCIONES + 1)]
        self.assertTrue(V.validar_prueba(p))

    def test_criterio_invalido_con_ruta(self):
        p = self.base()
        p["pasos"][1]["criterio"]["de"][0]["igaul"] = 1
        self.assertTrue(any("pasos[1].criterio.de[0].igaul" in e for e in V.validar_prueba(p)))

    def test_variables_usadas_solo_si_estan_definidas_antes(self):
        p = self.base()
        p["pasos"].insert(0, {"id": "antes", "curl": "curl http://api.ejemplo.com/x -H 'X-T: ${token}'"})
        self.assertTrue(any("«token» no está definida" in e for e in V.validar_prueba(p)))

    def test_secretos_requeridos(self):
        self.assertEqual(V.secretos_requeridos(self.base()), {"login_clave"})


if __name__ == "__main__":
    unittest.main()
