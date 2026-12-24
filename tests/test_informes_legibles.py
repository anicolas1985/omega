"""Informes que se leen sin conocer los motores: veredicto, temas, remediación agrupada y formato en español."""
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from omega import analisis, data, reporting


def hallazgo(rule, severity="alta", priority="P2", capability="IaC", path="infra/main.tf", line=1, message="", **extra):
    return {"id": rule, "rule": rule, "severity": severity, "priority": priority, "capability": capability,
            "path": path, "line": line, "message": message, "engine": "checkov", **extra}


S3 = [hallazgo("CKV_AWS_%d" % n, message="Ensure S3 control %d" % n) for n in (18, 20, 21)]
SG = [hallazgo("CKV_AWS_24", line=6, message="Ensure no security groups allow ingress to port 22")]
SAST = [hallazgo("omega.authz", "media", "P3", "SAST", "src/server.js", 31, "Falta control de autorización")]


def item(kind, findings, **extra):
    base = {"id": "ev-1", "report_type": kind, "created": "2026-12-19T12:39:05.714138+00:00", "state": "partial",
            "status": "parcial", "findings_count": len(findings), "components_count": 0, "engines": ["checkov"],
            "not_evaluated": ["semgrep"], "limitations": ["Una evaluación es una fotografía fechada."],
            "risk_level": reporting.risk_level(findings), "risk_reason": reporting.risk_reason(findings),
            "coverage": {}, "findings": findings, **extra}
    return base


class Veredicto(unittest.TestCase):
    def test_kev_secreto_o_critico_no_es_apto(self):
        for f in (hallazgo("a", priority="P0"), hallazgo("b", priority="P1"), hallazgo("c", "critica")):
            self.assertEqual(reporting.veredicto([f], "completa")[0], "No apto")

    def test_altos_o_cobertura_parcial_piden_condiciones(self):
        self.assertEqual(reporting.veredicto(S3, "completa")[0], "Apto con condiciones")
        self.assertEqual(reporting.veredicto([], "parcial")[0], "Evaluación incompleta")
        self.assertEqual(reporting.veredicto([], "completa", "failed")[0], "Evaluación incompleta")
        self.assertIn("cobertura pendiente", reporting.veredicto([], "parcial")[1])

    def test_sin_hallazgos_y_cobertura_completa(self):
        self.assertEqual(reporting.veredicto([hallazgo("x", "baja", "P4")], "completa")[0], "Apto en lo evaluado")


class Remediacion(unittest.TestCase):
    def test_iac_se_agrupa_por_recurso_y_el_resto_por_regla(self):
        grupos = reporting.agrupar(S3 + SG + SAST)
        self.assertEqual([len(g) for g in grupos.values()], [3, 1, 1])
        self.assertIn("infra/main.tf:1", grupos)
        self.assertEqual(list(grupos)[-1], "omega.authz · src/server.js")  # P3 después de P2

    def test_usa_la_remediacion_del_motor_y_si_no_una_guia(self):
        self.assertEqual(reporting.tratamiento(hallazgo("r", remediation="Rotar la clave.")), "Rotar la clave.")
        guia = reporting.tratamiento(S3[0])
        self.assertIn("Ensure S3 control 18", guia)
        self.assertNotIn("Analizar, confirmar aplicabilidad", guia)

    def test_html_agrupa_con_plazo_y_responsable(self):
        acciones = [{"finding_id": f["id"], "rule": f["rule"], "location": f["path"], "line": f["line"],
                     "severity": f["severity"], "priority": f["priority"], "title": reporting.titulo(f),
                     "group": reporting.grupo(f), "treatment": reporting.tratamiento(f),
                     "due_days": reporting.PLAZO_DIAS[f["priority"]]} for f in S3 + SAST]
        html = reporting.as_html({**item("remediacion", []), "findings": None, "actions": acciones}).decode()
        self.assertEqual(html.count("<h3>"), 2)
        self.assertIn("plazo sugerido 30 días", html)
        self.assertIn("Responsable", html)
        self.assertIn("PLAN DE REMEDIACIÓN GENERADO POR OMEGA", html)


class Ejecutivo(unittest.TestCase):
    def test_resumen_con_veredicto_conteos_y_temas(self):
        base = item("ejecutivo", S3 + SG + SAST)
        resumen = reporting.resumen_ejecutivo(base)
        self.assertEqual(resumen["veredicto"], "Evaluación incompleta")
        self.assertEqual(resumen["severidades"], {"alta": 4, "media": 1})
        self.assertEqual(resumen["temas"][0], {"tema": "infra/main.tf:1 · 3 controles", "prioridad": "P2", "hallazgos": 3})
        self.assertIn("sin datos de KEV/EPSS", resumen["motivo_riesgo"])
        html = reporting.as_html({**base, "summary": resumen}).decode()
        self.assertIn("Veredicto: Evaluación incompleta", html)
        self.assertIn("INFORME EJECUTIVO GENERADO POR OMEGA", html)
        self.assertNotIn("TÉCNICO", html)
        pdf = reporting.as_pdf({**base, "summary": resumen})
        self.assertIn(b"Veredicto", pdf)


class Formato(unittest.TestCase):
    def test_estado_y_fecha_en_espanol(self):
        self.assertEqual(reporting.estado("partial"), "Parcial")
        self.assertEqual(reporting.fecha("2026-12-19T12:39:05.714138+00:00"), "19/12/2026 09:39 (AR)")
        html = reporting.as_html(item("tecnico", S3)).decode()
        self.assertIn("Estado: Parcial", html)
        self.assertNotIn("partial", html.split("<h2>")[0])

    def test_titulo_legible_y_regla_secundaria(self):
        html = reporting.as_html(item("tecnico", S3)).decode()
        self.assertIn("<strong>P2 · Ensure S3 control 18</strong>", html)
        self.assertIn("Regla CKV_AWS_18", html)

    def test_inventario_datos_en_html_y_pdf(self):
        base = item("tecnico", [], alcance_datos={"operaciones": 3, "con_datos": 2, "con_diferencias": 1})
        self.assertIn("2 de 3 operaciones con evidencia de campos", reporting.as_html(base).decode())
        self.assertIn(b"2 de 3 operaciones con evidencia de campos", reporting.as_pdf(base))

    def test_pdf_tecnico_trae_las_secciones_del_html(self):
        pdf = reporting.as_pdf(item("tecnico", S3 + SAST))
        for seccion in (b"Resumen de la evaluaci", b"Tipo de hallazgo por prioridad", b"Hallazgos por prioridad", b"Rama declarada", b"Lo primero a atender", b"Cobertura por capacidad"):
            self.assertIn(seccion, pdf)


class CssTablas(unittest.TestCase):
    """Las tablas no parten palabras letra por letra en móvil, la columna Severidad no se corta y la impresión las conserva."""
    css = reporting.REPORT_STYLE

    def regla(self, selector):
        import re
        return " ".join(re.findall(r"(?:^|[}\s])" + re.escape(selector) + r"\{([^}]*)\}", self.css))

    def test_encabezados_no_se_parten_dentro_de_la_palabra(self):
        th = self.regla("th")
        self.assertIn("overflow-wrap:normal", th)
        self.assertIn("min-width:", th)

    def test_celdas_parten_solo_lo_que_no_entra(self):
        self.assertIn("overflow-wrap:anywhere", self.regla("td,th"))
        self.assertIn("overflow-wrap:break-word", self.regla("td"))

    def test_movil_desplaza_la_tabla_sin_ensanchar_la_pagina(self):
        movil = self.css.split("@media (max-width:820px){", 1)[1]
        self.assertIn("overflow-x:auto", movil)
        self.assertIn("display:block", movil)

    def test_impresion_muestra_todo_el_ancho_y_repite_encabezados(self):
        imp = self.css.split("@media print{", 1)[1]
        self.assertIn("overflow:visible", imp)
        self.assertIn("thead{display:table-header-group}", imp)

    def test_hash_de_estilo_coincide_con_el_css_en_linea(self):
        import base64, hashlib
        html = reporting.as_html(item("tecnico", S3)).decode()
        estilo = html.split("<style>", 1)[1].split("</style>", 1)[0]
        self.assertEqual(estilo, self.css)
        self.assertEqual(reporting.REPORT_STYLE_HASH, base64.b64encode(hashlib.sha256(estilo.encode()).digest()).decode())


class AccesibilidadClasicos(unittest.TestCase):
    def html(self, kind="tecnico"):
        return reporting.as_html(item(kind, S3, tools=[{"label": "Checkov", "capabilities": ["IaC"], "image": "x",
                                                         "estado": "ok", "bases": ""}])).decode()

    def test_todo_th_declara_su_alcance(self):
        import re
        for kind in ("ejecutivo", "tecnico", "remediacion"):
            html = self.html(kind)
            ths = re.findall(r"<th[ >][^>]*>?", html)
            self.assertTrue(ths)
            for th in ths:
                self.assertRegex(th, r"scope='(col|row)'")

    def test_encabezado_de_columna_y_de_fila(self):
        html = self.html("ejecutivo")
        self.assertIn("<thead><tr><th scope='col'>Motor</th>", html)

    def test_main_con_salto_de_contenido(self):
        html = self.html()
        self.assertEqual(html.count("<main id='contenido'>"), 1)
        self.assertIn("<a class='salto' href='#contenido'>Saltar al contenido</a>", html)
        self.assertLess(html.index("class='salto'"), html.index("<main"))
        self.assertLess(html.index("<h1>"), html.index("</main>"))
        self.assertLess(html.index("</main>"), html.index("</body>"))

    def test_movimiento_reducido_y_foco_del_salto(self):
        css = reporting.REPORT_STYLE
        self.assertIn("prefers-reduced-motion:reduce", css)
        self.assertIn(".salto:focus", css)

    def test_gris_secundario_cumple_contraste_aa(self):
        def lum(h):
            c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
            c = [x / 12.92 if x <= .03928 else ((x + .055) / 1.055) ** 2.4 for x in c]
            return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]
        def ratio(a, b):
            hi, lo = sorted((lum(a), lum(b)), reverse=True)
            return (hi + .05) / (lo + .05)
        # gris secundario del portable (#5B6472) sobre su fondo (#F6F7F9) y sobre blanco
        for fondo in ("#F6F7F9", "#FFFFFF"):
            self.assertGreaterEqual(ratio("#5B6472", fondo), 4.5)
        from omega.web.informe import informe_completo
        self.assertIn("#5B6472", __import__("inspect").getsource(informe_completo))


SHA_A = "a" * 64
SHA_B = "0123456789abcdef" * 4


class Trazabilidad(unittest.TestCase):
    """Huellas de la evidencia, límites de lo evaluado y aviso cuando falta commit o huella de la fuente."""
    artefactos = [{"motor": "checkov", "sha256": SHA_A, "created": "2026-12-19T12:39:05+00:00"},
                  {"motor": "semgrep", "sha256": SHA_B, "created": "2026-12-19T12:40:05+00:00"}]

    def item(self, kind="tecnico", **extra):
        return item(kind, S3, artifacts=self.artefactos, **extra)

    def test_html_lista_huellas_de_cada_artefacto(self):
        for kind in ("ejecutivo", "tecnico", "remediacion"):
            html = reporting.as_html(self.item(kind)).decode()
            self.assertIn("<h2>Trazabilidad de la evidencia</h2>", html)
            self.assertIn("<th scope='col'>SHA-256</th>", html)
            self.assertIn("<code>" + SHA_A + "</code>", html)
            self.assertIn("<code>" + SHA_B + "</code>", html)

    def test_aviso_cuando_falta_commit_y_huella_de_la_fuente(self):
        html = reporting.as_html(self.item()).decode()
        self.assertIn("Sin commit ni huella de la fuente en los metadatos del informe", html)
        con = reporting.as_html(self.item(commit="abc1234", source_sha256=SHA_A)).decode()
        self.assertNotIn("Sin commit ni huella", con)
        self.assertIn("Commit: <code>abc1234</code>", con)
        self.assertIn("Huella de la fuente: <code>" + SHA_A + "</code>", con)

    def test_limites_de_la_evaluacion_en_un_solo_bloque(self):
        html = reporting.as_html(self.item()).decode()
        self.assertIn("Alcance: 1 de 2 motores con evidencia", html)
        self.assertIn("Sin evidencia: semgrep", html)

    def test_sin_artefactos_lo_dice(self):
        html = reporting.as_html(item("tecnico", S3)).decode()
        self.assertIn("No hay artefactos con huella en esta evaluación", html)

    def test_texto_de_terceros_escapado_y_valores_raros_omitidos(self):
        raro = [{"motor": "<img src=x onerror=alert(1)>", "sha256": "token=AKIAABCDEFGHIJKLMNOP", "created": "<b>"}]
        html = reporting.as_html(item("tecnico", S3, artifacts=raro, commit="<script>x</script>")).decode()
        self.assertNotIn("<img src=x", html)
        self.assertNotIn("<script>x", html)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", html)
        self.assertIn("&lt;img src=x", html)
        self.assertIn("valor no válido omitido", html)

    def test_commit_con_forma_de_token_no_se_imprime(self):
        for secreto in ("ghp_aB3dEf9Gh1JkLm0pQrStUvWxYz1234567890", "AKIAIOSFODNN7EXAMPLE", "password123", "release-2.0"):
            html = reporting.as_html(item("tecnico", S3, commit=secreto)).decode()
            self.assertNotIn(secreto, html)
            self.assertIn("valor no válido omitido", html)
        abreviado = reporting.as_html(item("tecnico", S3, commit="2dbe748")).decode()
        self.assertIn("2dbe748", abreviado)

    def test_pdf_incluye_huellas_y_aviso(self):
        pdf = reporting.as_pdf(self.item())
        self.assertIn(b"Trazabilidad de la evidencia", pdf)
        self.assertIn(SHA_A.encode(), pdf)
        self.assertIn(b"Sin commit ni huella de la fuente", pdf)

    def test_portable_comparte_las_huellas_y_el_aviso(self):
        from omega.web.informe import informe_completo as ic
        html = ic._huellas_html(self.item())
        self.assertIn(SHA_A, html)
        self.assertIn("Sin commit ni huella de la fuente", html)
        self.assertNotIn("<script", ic._huellas_html(item("tecnico", S3, artifacts=[{"motor": "<script>", "sha256": SHA_A}])))


class FuenteDesdeAnalyze(unittest.TestCase):
    """El flujo real: analyze entrega commit y huella de la fuente y el informe deja de avisar que faltan."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        patcher = patch.object(data, "ROOT", Path(self.temp.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        data.initialize()

    def evaluacion(self, con_revision):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("a.txt", "x")
        src = data.store_input(buf.getvalue())
        if con_revision:
            with data.connect() as con:
                con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)", (src, "https://git.example/r.git", "2dbe748a1c", "main"))
        return analisis.analyze(data.create(src, "normal", checks=["sbom"]), enrich=False), src

    def test_analyze_trae_commit_y_huella(self):
        result, src = self.evaluacion(True)
        with data.connect() as con:
            esperado = con.execute("SELECT sha256 FROM inputs WHERE id=?", (src,)).fetchone()[0]
        self.assertEqual(result["commit"], "2dbe748a1c")
        self.assertEqual(result["source_sha256"], esperado)
        t = reporting.trazabilidad(result)
        self.assertIsNone(t["aviso"])
        self.assertIn(("Commit", "2dbe748a1c"), t["fuente"])

    def test_carga_de_archivo_sin_commit_conserva_la_huella(self):
        result, _ = self.evaluacion(False)
        self.assertIsNone(result["commit"])
        self.assertRegex(result["source_sha256"], "^[0-9a-f]{64}$")
        self.assertIsNone(reporting.trazabilidad(result)["aviso"])

    def test_demo_sin_fuente_registrada_mantiene_el_aviso(self):
        result = analisis.analyze(data.create("demo", "normal", checks=["sbom"]), enrich=False)
        self.assertIsNone(result["commit"])
        self.assertIsNone(result["source_sha256"])
        self.assertIsNotNone(reporting.trazabilidad(result)["aviso"])


if __name__ == "__main__":
    unittest.main()
