"""docs/API_CORE.md tiene que coincidir con la tabla RUTAS: mismas rutas, mismos métodos y misma cantidad."""
import pathlib
import re
import unittest

from omega import api, openapi

DOC = pathlib.Path(__file__).resolve().parent.parent / "docs" / "API_CORE.md"


def normalizar(ruta):
    # {evaluacion} y {ejecutivo|tecnico|remediacion} cuentan como el mismo segmento.
    return re.sub(r"\{[^}]*\}", "{}", ruta)


def rutas_del_documento():
    pares = set()
    for linea in DOC.read_text(encoding="utf-8").splitlines():
        # El \\| dentro de las llaves es una barra de la alternativa, no un separador de celdas.
        celdas = [c.strip() for c in linea.replace("\\|", "\x00").split("|")]
        celdas = [c.replace("\x00", "|") for c in celdas]
        if len(celdas) < 4 or celdas[1] not in ("GET", "POST", "PATCH"):
            continue
        for ruta in re.findall(r"`([^`]+)`", celdas[2]):
            if ruta.startswith("/"):
                pares.add((celdas[1], normalizar(ruta)))
    return pares


def rutas_de_la_tabla():
    pares = set()
    for ruta in api.RUTAS:
        patron = ruta.patron
        if isinstance(patron, str):
            pares.add((ruta.metodo, normalizar(patron)))
    return pares


class DocumentoApiCore(unittest.TestCase):
    def test_cantidad_declarada_coincide_con_la_tabla(self):
        texto = DOC.read_text(encoding="utf-8")
        cifra = re.search(r"\((\d+) entradas\)", texto)
        self.assertIsNotNone(cifra, "el encabezado tiene que declarar la cantidad de entradas")
        self.assertEqual(int(cifra.group(1)), len(api.RUTAS))

    def test_cada_ruta_de_la_especificacion_esta_documentada(self):
        documentadas = rutas_del_documento()
        for camino, operaciones in openapi.especificacion()["paths"].items():
            for metodo in operaciones:
                par = (metodo.upper(), normalizar(camino))
                self.assertIn(par, documentadas, f"falta en la doc: {par}")

    def test_cada_ruta_documentada_existe_en_la_especificacion(self):
        spec = {(m.upper(), normalizar(c))
                for c, ops in openapi.especificacion()["paths"].items() for m in ops}
        for metodo, ruta in rutas_del_documento():
            if ruta.startswith("/api/") or ruta.startswith("/internal/"):
                self.assertIn((metodo, ruta), spec, f"la doc describe una ruta que no existe: {metodo} {ruta}")


if __name__ == "__main__":
    unittest.main()
