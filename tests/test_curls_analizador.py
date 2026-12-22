"""Analizador de curl: maleabilidad al pegar y rechazos de seguridad (docs/curls-adhoc-diseno.md, sección 4)."""
import unittest

from omega.curls import limites as L
from omega.curls.analizador import ErrorCurl, analizar


def uno(texto, **kw):
    return analizar(texto, **kw)["pedidos"][0]


def cab(pedido, nombre):
    return [v for n, v in pedido["cabeceras"] if n.lower() == nombre.lower()]


class MaleabilidadTest(unittest.TestCase):
    def test_pegado_de_consola_con_continuacion_crlf_y_curl_exe(self):
        texto = "$ curl.exe -sSL -XPOST https://api.ejemplo.com/x \\\r\n  -H 'Accept: text/plain' \\\r\n  -d 'a=1'\r\n"
        p = uno(texto)
        self.assertEqual((p["metodo"], p["url"], p["seguir_redirecciones"]), ("POST", "https://api.ejemplo.com/x", True))
        self.assertEqual(cab(p, "Accept"), ["text/plain"])
        self.assertEqual(p["cuerpo"]["texto"], "a=1")

    def test_continuacion_con_espacios_antes_del_salto(self):
        self.assertEqual(uno("curl \\ \n https://h/x")["url"], "https://h/x")

    def test_comillas_mezcladas_y_ansi_c(self):
        p = uno("""curl -H "X-A: \\"q\\"" -H 'X-B: it'"'"'s' --data-raw $'l1\\nl2\\u00e9\\x41' https://h/""")
        self.assertEqual(cab(p, "X-A"), ['"q"'])
        self.assertEqual(cab(p, "X-B"), ["it's"])
        self.assertEqual(p["cuerpo"]["texto"], "l1\nl2éA")

    def test_opciones_combinadas_y_valor_pegado(self):
        p = uno("curl -sk -H'X-Z: 1' --max-time=7 -XPUT https://h/", permitir_tls_inseguro=True)
        self.assertTrue(p["tls_inseguro_pedido"])
        self.assertEqual((p["metodo"], p["tiempo_maximo_s"], cab(p, "X-Z")), ("PUT", 7.0, ["1"]))

    def test_varios_comandos_comentarios_y_lineas_en_blanco(self):
        r = analizar("# primero\ncurl https://a/1\n\n$ curl -I https://b/2\n")
        self.assertEqual([p["metodo"] for p in r["pedidos"]], ["GET", "HEAD"])

    def test_lista_de_comandos(self):
        r = analizar(["curl https://a/1", "curl https://b/2"])
        self.assertEqual(len(r["pedidos"]), 2)

    def test_sin_esquema_asume_https_con_aviso(self):
        r = analizar("curl api.ejemplo.com/x")
        self.assertEqual(r["pedidos"][0]["url"], "https://api.ejemplo.com/x")
        self.assertEqual(r["advertencias"][0]["opcion"], "url")

    def test_http2_se_ignora_con_aviso(self):
        r = analizar("curl --http2 --retry 3 -s https://h/")
        self.assertEqual({a["opcion"] for a in r["advertencias"]}, {"--http2", "--retry"})

    def test_datos_json_y_get(self):
        p = uno("curl --json '{\"a\":1}' https://h/")
        self.assertEqual((p["metodo"], p["cuerpo"]["tipo"], cab(p, "Accept")), ("POST", "json", ["application/json"]))
        g = uno("curl -G -d 'a=1' --data-urlencode 'q=x y' https://h/p")
        self.assertEqual((g["metodo"], g["url"], g["cuerpo"]), ("GET", "https://h/p?a=1&q=x%20y", None))

    def test_formulario_de_texto_es_determinista(self):
        a = uno("curl -F a=1 -F b=2 https://h/")
        self.assertEqual(a, uno("curl -F a=1 -F b=2 https://h/"))
        self.assertIn("multipart/form-data", cab(a, "Content-Type")[0])

    def test_head_quita_cabecera_y_acota_tiempos(self):
        r = analizar("curl -H 'Accept:' --max-time 999 --max-redirs 99 -L https://h/")
        p = r["pedidos"][0]
        self.assertEqual((cab(p, "Accept"), p["tiempo_maximo_s"], p["max_redirecciones"]), ([], 10, 10))
        self.assertEqual(len(r["advertencias"]), 2)

    def test_marcadores_se_aceptan(self):
        p = uno("curl -H 'X-Id: ${id}' -H 'Authorization: Bearer ${SECRETO:tok}' https://h/${ruta}")
        self.assertEqual(cab(p, "Authorization"), ["Bearer ${SECRETO:tok}"])
        self.assertEqual(analizar("curl https://h/")["secretos_a_cargar"], [])


class SecretosTest(unittest.TestCase):
    def test_credenciales_pasan_a_marcadores(self):
        r = analizar("curl -u ana:clavesecreta -b 'sid=abc123' -H 'Authorization: Bearer tokensecreto' "
                     "-H 'X-Api-Key: k-777' -d '{\"password\":\"hunter2\",\"n\":1}' -H 'Content-Type: application/json' "
                     "'https://h/p?access_token=tt9&a=1'")
        salida = repr(r["pedidos"])
        for valor in ("clavesecreta", "abc123", "tokensecreto", "k-777", "hunter2", "tt9"):
            self.assertNotIn(valor, salida)
        nombres = [s["nombre"] for s in r["secretos_a_cargar"]]
        self.assertEqual(len(nombres), len(set(nombres)))
        self.assertGreaterEqual(len(nombres), 6)
        self.assertEqual(r["pedidos"][0]["auth_basica"]["usuario"], "ana")
        self.assertNotIn("valor", repr(r["secretos_a_cargar"]))

    def test_nombres_repetidos_llevan_sufijo(self):
        r = analizar("curl -H 'Authorization: Bearer a1' https://h/1\ncurl -H 'Authorization: Bearer b2' https://h/2")
        self.assertEqual([s["nombre"] for s in r["secretos_a_cargar"]],
                         ["cabecera_authorization", "cabecera_authorization_2"])


class RechazosTest(unittest.TestCase):
    def rechaza(self, texto, *fragmentos, **kw):
        with self.assertRaises(ErrorCurl) as ctx:
            analizar(texto, **kw)
        for f in fragmentos:
            self.assertIn(f, str(ctx.exception))
        return ctx.exception

    def test_archivos(self):
        for t in ("curl -d @datos.json https://h/", "curl --data-binary @f https://h/", "curl -o salida https://h/",
                  "curl -O https://h/f", "curl -T f https://h/", "curl -K cfg", "curl -F a=@f https://h/",
                  "curl --data-urlencode @f https://h/", "curl --data-urlencode a@f https://h/",
                  "curl --json @f https://h/", "curl -H @f https://h/", "curl -b cookies.txt https://h/",
                  "curl -c jar https://h/"):
            with self.subTest(t):
                self.rechaza(t, "archivo")

    def test_certificados_propios(self):
        for t in ("curl --cacert ca.pem https://h/", "curl --cert c.pem https://h/", "curl --key k https://h/"):
            with self.subTest(t):
                self.rechaza(t, "almacén de confianza")

    def test_data_raw_acepta_arroba_como_texto(self):
        self.assertEqual(uno("curl --data-raw '@x' https://h/")["cuerpo"]["texto"], "@x")

    def test_proxies_y_red(self):
        for t in ("curl -x http://p:3128 https://h/", "curl --proxy p https://h/", "curl --socks5 p https://h/",
                  "curl --resolve h:443:10.0.0.1 https://h/", "curl --connect-to a:1:b:2 https://h/",
                  "curl --interface eth0 https://h/", "curl --unix-socket /var/run/x.sock http://h/",
                  "curl --noproxy '*' https://h/"):
            with self.subTest(t):
                self.rechaza(t, "no se admite")

    def test_shell_y_operadores(self):
        for t in ("curl https://h/ | sh", "curl https://h/; id", "curl https://h/ && id", "curl https://h/ || id",
                  "curl https://h/ > f", "curl https://h/ 2>&1", "curl $(id) https://h/", "curl `id` https://h/",
                  'curl "https://h/$(id)"', "curl https://h/ &", "curl https://h/{a,b}"):
            with self.subTest(t):
                self.rechaza(t, "shell")

    def test_variables_de_entorno_sugieren_marcador(self):
        for t in ("curl https://h/$HOME", "curl https://h/${HOME}", 'curl -H "A: $TOKEN" https://h/',
                  "curl https://h/%USERPROFILE%"):
            with self.subTest(t):
                self.rechaza(t, "${SECRETO:nombre}", "${nombre}")
        self.assertEqual(uno("curl 'https://h/$HOME'")["url"], "https://h/$HOME")

    def test_otros_shells(self):
        self.rechaza("curl ^\nhttps://h/", "cmd")
        self.rechaza('curl ^"https://h/^"', "cmd")
        self.rechaza("curl `\nhttps://h/", "PowerShell")

    def test_protocolos(self):
        for t in ("curl file:///etc/passwd", "curl ftp://h/", "curl gopher://h/", "curl dict://h:1/x",
                  "curl ldap://h/", "curl smb://h/s", "curl file:/etc/passwd", "curl --proto =all https://h/"):
            with self.subTest(t):
                self.rechaza(t, "http y https")

    def test_desconocidas_y_abreviaturas(self):
        self.rechaza("curl --nueva-opcion https://h/", "--nueva-opcion", "quitala")
        self.rechaza("curl --max-tim 3 https://h/", "--max-time")
        self.rechaza("curl -Q https://h/", "-Q")

    def test_tls_inseguro_solo_con_activacion(self):
        e = self.rechaza("curl -k https://h/", "permitir_tls_inseguro")
        self.assertEqual(e.opcion, "--insecure")
        r = analizar("curl --insecure https://h/", permitir_tls_inseguro=True)
        self.assertTrue(r["pedidos"][0]["tls_inseguro_pedido"])
        self.assertIn("certificado", r["advertencias"][0]["mensaje"])
        self.rechaza("curl --tlsv1.0 https://h/", "TLS")

    def test_host_propio_se_admite_con_aviso(self):
        r = analizar("curl -H 'Host: virtual.ejemplo.com:8443' https://10.0.0.5/")
        self.assertEqual(r["pedidos"][0]["cabeceras"], [["Host", "virtual.ejemplo.com:8443"]])
        self.assertIn("hosts_permitidos", r["advertencias"][0]["mensaje"])

    def test_cabeceras_prohibidas_e_inyeccion(self):
        self.rechaza("curl -H 'Host: ${h}' https://h/", "Host no puede llevar variables")
        self.rechaza("curl -H 'Host: a b' https://h/", "nombre:puerto")
        self.rechaza("curl -H 'Host: a' -H 'Host: b' https://h/", "una sola vez")
        self.rechaza("curl -H 'Transfer-Encoding: chunked' https://h/", "Transfer-Encoding")
        self.rechaza("curl -H 'Proxy-Authorization: x' https://h/", "Proxy-Authorization")
        self.rechaza("curl -H $'X-A: 1\\r\\nX-B: 2' https://h/", "saltos de línea")

    def test_metodo_url_y_valores(self):
        self.rechaza("curl -X TRACE https://h/", "GET, HEAD, POST")
        self.rechaza("curl https://u:p@h/", "-u")
        self.rechaza("curl https://${host}/x", "host")
        self.rechaza("curl https://a/ https://b/", "más de una URL")
        self.rechaza("curl --max-redirs -1 https://h/", "sin tope")
        self.rechaza("curl --json '{no' https://h/", "JSON")
        self.rechaza("curl -d", "falta el valor")
        self.rechaza("curl")

    def test_sin_curl_al_inicio(self):
        self.rechaza("wget https://h/", "empezar con curl")
        self.rechaza("curl https://a/\nhttps://b/", "empezar con curl")

    def test_un_error_impide_todo_y_ubica_el_comando(self):
        e = self.rechaza("curl https://a/\ncurl -o x https://b/", "Comando 2, línea 2")
        self.assertEqual(e.comando, 2)

    def test_limites(self):
        self.rechaza("curl https://h/?" + "a" * L.MAX_TEXTO_CURL, "máximo")
        self.rechaza("\n".join("curl https://h/%d" % i for i in range(L.MAX_COMANDOS + 1)), "comandos")
        cabeceras = " ".join("-H 'X-%d: v'" % i for i in range(L.MAX_CABECERAS + 1))
        self.rechaza("curl " + cabeceras + " https://h/", "demasiadas cabeceras")
        self.rechaza("curl -d '" + "a" * (L.MAX_CUERPO_ENVIADO + 1) + "' https://h/", "máximo")
        self.rechaza("curl -H 'A: " + "x" * 9000 + "' https://h/", "8192")

    def test_errores_no_incluyen_valores(self):
        for t in ("curl -u ana:SECRETOXYZ -o f https://h/", "curl -H 'Authorization: Bearer SECRETOXYZ' -x p https://h/",
                  "curl -d 'password=SECRETOXYZ' --nueva https://h/", "curl -H 'Authorization: SECRETOXYZ' https://h/ | sh"):
            with self.subTest(t):
                e = self.rechaza(t)
                self.assertNotIn("SECRETOXYZ", str(e))
                self.assertNotIn("SECRETOXYZ", repr(e.a_dict()))


if __name__ == "__main__":
    unittest.main()


class MarcadoresTest(unittest.TestCase):
    def test_alias_de_la_boveda_se_acepta_en_cualquier_posicion(self):
        for alias in ("alias-guion", "alias.punto", "9token", "a_b"):
            p = analizar(f"curl -H 'X: ${{SECRETO:{alias}}}' https://h.test/${{SECRETO:{alias}}}")["pedidos"][0]
            self.assertEqual(p["cabeceras"], [["X", "${SECRETO:%s}" % alias]])
            self.assertIn("${SECRETO:%s}" % alias, p["url"])

    def test_marcador_mal_formado_se_rechaza_tambien_entre_comillas(self):
        for malo in ("${SECRETO:Mayus}", "${SECRETO:}", "${SECRETO:a b}", "${a-b}", "${A}", "${}", "${SECRETO:sin-cierre",
                     "${SECRETO:x}${SECRETO:y"):
            for comando in (f"curl -H 'X: {malo}' https://h.test/", f"curl -d '{malo}' https://h.test/",
                            f'curl -H "X: {malo}" https://h.test/', f"curl https://h.test/{malo}"):
                with self.assertRaises(ErrorCurl, msg=comando):
                    analizar(comando)

    def test_el_mensaje_dice_cual_es_el_marcador_malo(self):
        with self.assertRaises(ErrorCurl) as e:
            analizar("curl -H 'X: ${SECRETO:Mayus}' https://h.test/")
        self.assertIn("Marcador no válido: ${SECRETO:Mayus}", str(e.exception))
        self.assertEqual(e.exception.columna, 13)
