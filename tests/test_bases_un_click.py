"""Actualización de bases offline desde Ajustes: pedidos, activación del lote y alineación de hosts."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from omega import bases, data
from omega.errores import EntradaInvalida

RAIZ = Path(__file__).resolve().parents[1]
LOTE = "lote-20261219T200000Z-abcd1234"


class Pedidos(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.object(data, "ROOT", Path(self.tmp.name))
        p.start()
        self.addCleanup(p.stop)
        data.initialize()

    def test_uno_por_vez_y_el_estado_refleja_el_lote(self):
        with self.assertRaises(EntradaInvalida):
            bases.pedir("trivy;rm", "ana")
        pedido = bases.pedir("grype", "ana")
        with self.assertRaises(EntradaInvalida):
            bases.pedir("osv", "ana")
        self.assertTrue(bases.estado()["en_curso"])
        self.assertEqual(bases.tomar()["id"], pedido["id"])
        self.assertIsNone(bases.tomar())
        bases.terminar(pedido["id"], "lista", "ok", LOTE)
        estado = bases.estado()
        self.assertFalse(estado["en_curso"])
        self.assertEqual(estado["fecha_lote"], "2026-12-19T20:00:00Z")
        self.assertIsNotNone(estado["motores"]["grype"]["actualizada"])
        self.assertIsNone(estado["motores"]["trivy"]["ultimo"])

    def test_reinicio_del_worker_cierra_el_pedido_en_curso(self):
        bases.pedir("osv", "ana")
        bases.tomar()
        bases.interrumpir()
        self.assertEqual(bases.estado()["motores"]["osv"]["ultimo"]["estado"], "fallida")
        bases.pedir("osv", "ana")  # se puede volver a pedir


class Activacion(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.raiz = Path(self.tmp.name)
        anterior = self.raiz / "lote-20261201T000000Z-aaaaaaaa"
        for motor in ("trivy", "grype", "osv"):
            (anterior / motor).mkdir(parents=True)
            (anterior / motor / "viejo.db").write_text(motor)
        (self.raiz / "current").symlink_to(anterior.name)
        self.pedido = "ba-" + "a" * 20

    def test_activa_la_base_nueva_y_enlaza_las_demas(self):
        descarga = bases.preparar(self.raiz, self.pedido, "grype")
        (descarga / "6").mkdir()
        (descarga / "6" / "vulnerability.db").write_text("nueva")
        bases.activar(self.raiz, self.pedido, "grype", LOTE)
        actual = self.raiz / "current"
        self.assertEqual(os.readlink(actual), LOTE)
        self.assertEqual((actual / "grype/6/vulnerability.db").read_text(), "nueva")
        self.assertEqual((actual / "osv/viejo.db").stat().st_ino,
                         (self.raiz / "lote-20261201T000000Z-aaaaaaaa/osv/viejo.db").stat().st_ino)
        self.assertIn("grype/6/vulnerability.db", (actual / "SHA256SUMS").read_text())
        self.assertFalse((self.raiz / "nuevo").exists())

    def test_descarga_incompleta_no_cambia_el_lote(self):
        descarga = bases.preparar(self.raiz, self.pedido, "trivy")
        (descarga / "db").mkdir()
        (descarga / "db/trivy.db").write_text("x")
        with self.assertRaises(ValueError):
            bases.activar(self.raiz, self.pedido, "trivy", LOTE)
        self.assertEqual(os.readlink(self.raiz / "current"), "lote-20261201T000000Z-aaaaaaaa")

    def test_enlace_simbolico_en_la_descarga_se_rechaza(self):
        descarga = bases.preparar(self.raiz, self.pedido, "osv")
        (descarga / "a.zip").write_text("x")
        (descarga / "fuga").symlink_to("/etc")
        with self.assertRaises(ValueError):
            bases.activar(self.raiz, self.pedido, "osv", LOTE)
        self.assertEqual(os.readlink(self.raiz / "current"), "lote-20261201T000000Z-aaaaaaaa")

    def test_parametros_con_rutas_se_rechazan(self):
        with self.assertRaises(ValueError):
            bases.activar(self.raiz, self.pedido, "osv", "../etc")
        with self.assertRaises(ValueError):
            bases.preparar(self.raiz, "../x", "osv")


class Manifiestos(unittest.TestCase):
    def test_hosts_de_la_politica_de_red_coinciden(self):
        politica = yaml.safe_load((RAIZ / "infra/k8s/omega-exec/bases-egress-policy.yaml").read_text())
        fqdns = {r["matchName"] for regla in politica["spec"]["egress"] for r in regla.get("toFQDNs", [])}
        self.assertEqual(fqdns, {h for hosts in bases.HOSTS.values() for h in hosts})

    def test_activar_y_preparar_no_tienen_red(self):
        for job in bases.jobs("ba-" + "a" * 20, "trivy", LOTE, {"trivy": "t"}, "b", "omega-exec"):
            rol = job["metadata"]["labels"]["omega-role"]
            self.assertEqual(rol, "bases-red" if "-bajar" in job["metadata"]["name"] else "bases")


if __name__ == "__main__":
    unittest.main()
