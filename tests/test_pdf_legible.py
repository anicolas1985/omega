"""PDF legible: resumen al comienzo, títulos con su contenido, tablas en filas y herramientas compactas.

Además prueba que cambiar el renderizado no toca las versiones guardadas: contenido y huella SHA-256 siguen igual.
"""
import hashlib
import io
import json
import re
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from omega import auth, data, informes_guardados, pdf, reporting, respaldo

sys.path.insert(0, str(Path(__file__).parent))
from test_informes_legibles import S3, SAST, item  # noqa: E402

LINEA = re.compile(r"BT /(F\d) (\d+) Tf (\d+) (\d+) Td \((.*?)\) Tj ET")


def paginas(contenido: bytes) -> list[list[tuple]]:
    """Por página: (fuente, tamaño, x, y, texto) de cada línea dibujada, sin el pie."""
    salida = []
    for m in re.finditer(rb"stream\n(.*?)\nendstream", contenido, re.S):
        lineas = [(f, int(s), int(x), int(y), t.replace("\\(", "(").replace("\\)", ")").replace("\\\\", "\\"))
                  for f, s, x, y, t in LINEA.findall(m.group(1).decode("latin-1"))]
        salida.append([l for l in lineas if not (l[0] == "F1" and l[1] == 7)])
    return salida


def textos(contenido: bytes) -> list[str]:
    return [l[4] for p in paginas(contenido) for l in p]


HERRAMIENTAS = [{"label": "Motor %d" % n, "capabilities": ["IaC", "SAST"], "estado": "sin ejecución registrada",
                 "image": "ghcr.io/omega/motor-%d@sha256:" % n + "ab" * 32, "bases": ""} for n in range(19)]


class Maquetacion(unittest.TestCase):
    def test_un_titulo_nunca_queda_solo_al_final_de_la_pagina(self):
        for relleno in range(30, 62):
            bloques = [("p", "linea %d" % n) for n in range(relleno)]
            bloques += [("h2", "Titulo"), ("p", "primera"), ("p", "segunda"), ("p", "tercera")]
            for numero, pagina in enumerate(paginas(pdf.build(bloques, "pie")), 1):
                self.assertNotEqual(pagina[-1][:2], ("F2", 12), f"relleno {relleno}, página {numero}")

    def test_fila_de_tabla_alinea_columnas_en_el_mismo_renglon(self):
        contenido = pdf.build([("fila", ((0.3, 0.7), ("Alta", "Texto de la segunda columna"))),
                               ("fila", ((0.3, 0.7), ("Media", "Otro texto")))], "pie")
        lineas = paginas(contenido)[0]
        alta = next(l for l in lineas if l[4] == "Alta")
        texto = next(l for l in lineas if l[4].startswith("Texto de la segunda"))
        self.assertEqual(alta[3], texto[3])
        self.assertLess(alta[2], texto[2])
        media = next(l for l in lineas if l[4] == "Media")
        self.assertLess(media[3], alta[3])

    def test_tabla_de_mas_de_una_pagina_repite_el_encabezado(self):
        anchos = (0.3, 0.7)
        bloques = [("fila_cab", (anchos, ("Severidad", "Descripcion")))]
        bloques += [("fila", (anchos, ("alta", "Hallazgo numero %d" % n))) for n in range(120)]
        bloques += [("p", "Texto posterior a la tabla")]
        paginas_pdf = paginas(pdf.build(bloques, "pie"))
        self.assertGreater(len(paginas_pdf), 2)
        for numero, pagina in enumerate(paginas_pdf[:-1], 1):
            self.assertEqual(pagina[0][4], "Severidad", f"página {numero}")
        self.assertEqual(textos(pdf.build(bloques, "pie")).count("Severidad"), len(paginas_pdf))

    def test_encabezado_no_se_repite_en_texto_que_sigue_a_la_tabla(self):
        anchos = (0.5, 0.5)
        bloques = [("fila_cab", (anchos, ("Col A", "Col B"))), ("fila", (anchos, ("1", "2")))]
        bloques += [("p", "linea %d" % n) for n in range(120)]
        self.assertEqual(textos(pdf.build(bloques, "pie")).count("Col A"), 1)

    def test_celda_larga_se_parte_dentro_de_su_columna(self):
        contenido = pdf.build([("fila", ((0.2, 0.8), ("x", "palabra " * 60)))], "pie")
        lineas = paginas(contenido)[0]
        self.assertGreater(len([l for l in lineas if l[2] > 100]), 3)
        self.assertEqual(len({l[2] for l in lineas if l[4] != "x"}), 1)

    def test_una_fila_no_se_corta_entre_paginas(self):
        for relleno in range(40, 62):
            bloques = [("p", "linea %d" % n) for n in range(relleno)] + [("fila", ((0.5, 0.5), ("a1", "b1\nb2\nb3")))]
            paginas_ = paginas(pdf.build(bloques, "pie"))
            donde = [i for i, p in enumerate(paginas_) for l in p if l[4] in ("a1", "b1", "b2", "b3")]
            self.assertEqual(len(set(donde)), 1, f"relleno {relleno}")

    def test_texto_se_escapa_y_codifica_en_cp1252(self):
        contenido = pdf.build([("fila", ((0.5, 0.5), ("(a)", "niño \\ ñandú")))], "pie")
        self.assertIn(b"\\(a\\)", contenido)
        self.assertIn("niño".encode("cp1252"), contenido)


class Contenido(unittest.TestCase):
    def test_el_resumen_va_antes_del_detalle_en_la_primera_pagina(self):
        for tipo in ("tecnico", "remediacion", "ejecutivo"):
            base = item(tipo, S3 + SAST)
            if tipo == "ejecutivo":
                base = {**base, "summary": reporting.resumen_ejecutivo(base)}
            if tipo == "remediacion":
                base = {**base, "findings": None, "actions": [
                    {"rule": f["rule"], "location": f["path"], "line": f["line"], "severity": f["severity"],
                     "priority": f["priority"], "title": reporting.titulo(f), "group": reporting.grupo(f),
                     "treatment": reporting.tratamiento(f), "due_days": 30} for f in S3]}
            primera = [l[4] for l in paginas(reporting.as_pdf(base))[0]]
            self.assertIn("Resumen", primera, tipo)
            resumen = primera.index("Resumen")
            self.assertTrue(any(t.startswith("Hallazgos únicos: 4") for t in primera[resumen:resumen + 8]), tipo)
            self.assertTrue(any(t.startswith("Cobertura:") for t in primera[resumen:resumen + 8]), tipo)
            self.assertLess(resumen, next(i for i, t in enumerate(primera) if t.startswith("Motores con evidencia")))

    def test_herramientas_en_una_fila_por_motor(self):
        base = item("ejecutivo", [], tools=HERRAMIENTAS)
        base["summary"] = reporting.resumen_ejecutivo(base)
        contenido = reporting.as_pdf(base)
        lineas = [l for p in paginas(contenido) for l in p]
        for n in (0, 18):
            motor = next(l for l in lineas if l[4] == "Motor %d" % n)
            self.assertTrue(any(l[3] == motor[3] and l[4] == "sin ejecución registrada" for l in lineas), n)
            self.assertTrue(any(l[3] == motor[3] and l[4] == "-" for l in lineas), n)  # columna Bases
        self.assertIn("sha256:", "".join(textos(contenido)))
        self.assertLessEqual(len(paginas(contenido)), 2)

    def test_acciones_de_remediacion_en_filas_con_severidad_y_plazo(self):
        acciones = [{"rule": f["rule"], "location": f["path"], "line": f["line"], "severity": f["severity"],
                     "priority": f["priority"], "title": reporting.titulo(f), "group": reporting.grupo(f),
                     "treatment": reporting.tratamiento(f), "due_days": 30} for f in S3]
        lineas = [l for p in paginas(reporting.as_pdf({**item("remediacion", []), "findings": None,
                                                         "actions": acciones})) for l in p]
        titulo = next(l for l in lineas if l[4].startswith("Ensure S3 control 18"))
        self.assertTrue(any(l[3] == titulo[3] and l[4] == "Alta" for l in lineas))
        self.assertTrue(any(l[4] == "Severidad" for l in lineas))

    def test_hallazgos_tecnicos_en_filas(self):
        lineas = [l for p in paginas(reporting.as_pdf(item("tecnico", S3 + SAST))) for l in p]
        titulo = next(l for l in lineas if l[4].startswith("Falta control de autorizaci"))
        self.assertTrue(any(l[3] == titulo[3] and l[4] == "Media" for l in lineas))


class VersionesGuardadas(unittest.TestCase):
    """Una versión guardada antes del cambio conserva contenido y huella; el respaldo la sigue verificando."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS)
        data.ROOT = Path(self.temp.name) / "datos"
        auth.BOOTSTRAP_FILE = Path(self.temp.name) / "no-existe"
        auth.ITERATIONS = 1000
        data.initialize(); auth.initialize(); informes_guardados.initialize()
        eid = data.create("demo", "normal")
        data.set_state(eid, "partial", "x")
        base = item("tecnico", S3 + SAST, id=eid, artifacts=[{"motor": "checkov", "sha256": "a" * 64, "created": "2026-11-01"}])
        self.contenido = json.dumps(base, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        self.huella = hashlib.sha256(self.contenido.encode("utf-8")).hexdigest()
        self.rid = "inf-" + "d" * 20
        with data.connect() as con:
            con.execute("INSERT INTO report_versions(id,evaluation_id,kind,version,state,partial,content,sha256,"
                        "created_by,created) VALUES(?,?,'tecnico',1,'borrador',1,?,?,'t','2026-11-01')",
                        (self.rid, eid, self.contenido, self.huella))

    def tearDown(self):
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = self.original
        self.temp.cleanup()

    def test_renderizar_no_cambia_contenido_ni_huella(self):
        renderizado = informes_guardados.rendered(self.rid)
        self.assertTrue(renderizado["integrity_ok"])
        self.assertIn(b"Resumen", reporting.as_pdf(renderizado))
        self.assertIn("Trazabilidad de la evidencia", reporting.as_html(renderizado).decode())
        with data.connect() as con:
            fila = con.execute("SELECT content,sha256 FROM report_versions WHERE id=?", (self.rid,)).fetchone()
        self.assertEqual(fila["content"], self.contenido)
        self.assertEqual(fila["sha256"], self.huella)
        self.assertTrue(informes_guardados.verify(self.rid))
        self.assertEqual(hashlib.sha256(fila["content"].encode()).hexdigest(), self.huella)

    def test_el_respaldo_sigue_verificando_la_version(self):
        buffer = io.BytesIO()
        respaldo.respaldar(buffer)
        destino = Path(self.temp.name) / "restaurado"
        destino.mkdir()
        with tarfile.open(fileobj=io.BytesIO(buffer.getvalue()), mode="r:gz") as tar:
            tar.extractall(destino, filter="data")
        resultado = respaldo.verificar(destino)
        self.assertEqual(resultado["informes_con_huella_alterada"], [])
        self.assertEqual(resultado["conteos"]["report_versions"], 1)


if __name__ == "__main__":
    unittest.main()


class DefectosDelPdf(unittest.TestCase):
    """G12 títulos pisados, G13 cortes de columna, G11 caracteres no latinos, G16 metadatos."""

    def test_el_titulo_no_queda_pisado_por_el_encabezado_de_la_tabla(self):
        bloques = [("h2", "Hallazgos"), ("fila_cab", ((0.5, 0.5), ("Severidad", "Hallazgo"))),
                   ("fila", ((0.5, 0.5), ("alta", "x")))]
        contenido = pdf.build(bloques, "pie")
        base = next(l[3] for l in paginas(contenido)[0] if l[4] == "Hallazgos")
        arriba = [int(m.group(1)) + int(m.group(2)) for m in
                  re.finditer(rb"0\.93 g \d+ (\d+) \d+ (\d+) re f", contenido)]
        self.assertTrue(arriba)
        self.assertGreaterEqual(base - arriba[0], 4)

    def test_el_corte_de_columna_no_parte_un_numero_de_linea(self):
        ruta = "src/main/java/com/ejemplo/servicio/ControladorDeClientes_app_10.py:15"
        for ancho in (0.2, 0.25, 0.3, 0.35, 0.4):
            lineas = [l[4] for l in paginas(pdf.build([("fila", ((ancho, 1 - ancho), (ruta, "x")))], "pie"))[0]
                      if l[4] != "x"]
            self.assertGreater(len(lineas), 1)
            self.assertEqual("".join(lineas), ruta)
            for anterior, siguiente in zip(lineas, lineas[1:]):
                self.assertFalse(anterior[-1].isalnum() and siguiente[0].isalnum(), (anterior, siguiente))

    def test_cuenta_los_caracteres_perdidos_y_lo_avisa_en_el_pdf(self):
        contenido = pdf.build([("h1", "Informe"), ("p", "Привет 日本 → ok"), ("fila", ((1,), ("😀",)))], "pie")
        self.assertTrue(any(t.startswith("9 caracteres no se pudieron mostrar") for t in textos(contenido)),
                        textos(contenido))
        self.assertIn("-> ok", " ".join(textos(contenido)))

    def test_sin_perdidas_no_hay_aviso(self):
        contenido = pdf.build([("h1", "Informe"), ("p", "niño → ñandú “ok” – ✓")], "pie")
        self.assertFalse(any("no se pudieron mostrar" in t for t in textos(contenido)))

    def test_metadatos_solo_titulo_e_idioma(self):
        contenido = pdf.build([("h1", "OMEGA | Informe técnico"), ("p", "x")], "pie")
        self.assertIn(b"/Lang (es-AR)", contenido)
        self.assertIn(b"/DisplayDocTitle true", contenido)
        self.assertIn(("<< /Title <FEFF%s> >>" % "OMEGA | Informe técnico".encode("utf-16-be").hex().upper()).encode(),
                      contenido)
        self.assertRegex(contenido, rb"/Info \d+ 0 R")
        for prohibido in (b"/Author", b"/Producer", b"/Creator", b"/CreationDate", b"/ModDate"):
            self.assertNotIn(prohibido, contenido)
        self.assertEqual(contenido, pdf.build([("h1", "OMEGA | Informe técnico"), ("p", "x")], "pie"))
