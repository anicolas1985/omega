import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from omega import analisis, data, engines, kube, transfer


def imagen_tar():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        info = tarfile.TarInfo("manifest.json")
        info.size = 2
        tar.addfile(info, io.BytesIO(b"[]"))
    return buffer.getvalue()


class PreparacionDeLaImagen(unittest.TestCase):
    def preparar(self, entradas):
        with tempfile.TemporaryDirectory() as base:
            work = Path(base)

            def download(path, dest):
                with zipfile.ZipFile(dest, "w") as z:
                    for name, content in entradas.items():
                        z.writestr(name, content)

            with mock.patch.object(transfer, "WORK", work), mock.patch.object(transfer, "download", download):
                transfer.prepare("ev-" + "a" * 20, "trivy-image")
            return sorted(p.relative_to(work / "repo").as_posix() for p in (work / "repo").rglob("*"))

    def test_extrae_solo_la_imagen_en_la_raiz(self):
        archivos = self.preparar({"app-main/src/a.py": "x", "app-main/build/omega-imagen.tar": imagen_tar()})
        self.assertEqual(archivos, ["omega-imagen.tar"])

    def test_sin_imagen_o_con_dos_es_error(self):
        with self.assertRaisesRegex(ValueError, "único omega-imagen.tar"):
            self.preparar({"src/a.py": "x"})
        with self.assertRaisesRegex(ValueError, "único omega-imagen.tar"):
            self.preparar({"a/omega-imagen.tar": imagen_tar(), "b/omega-imagen.tar": imagen_tar()})

    def test_rechaza_un_archivo_que_no_es_tar(self):
        with self.assertRaisesRegex(ValueError, "no es un archivo tar"):
            self.preparar({"omega-imagen.tar": "no soy un tar"})


class ContratoDeLaImagen(unittest.TestCase):
    def test_comando_offline_con_la_imagen_de_trivy(self):
        command = engines.CONTRACTS["trivy-image"]["command"]
        self.assertEqual(command[:4], ["trivy", "image", "--input", "/repo/omega-imagen.tar"])
        self.assertIn("--skip-db-update", command)
        self.assertEqual(engines.CHECKS["image"][1], "trivy-image")

    def test_job_monta_la_base_de_trivy_en_lectura(self):
        image = "omega-registry.invalid/omega/omega-v2-trivy-offline@sha256:" + "3" * 64
        job = kube.job_spec("ev-" + "a" * 20, "trivy-image", "scan", image, image, offline_bases=True)
        container = job["spec"]["template"]["spec"]["containers"][0]
        bases = [m for m in container["volumeMounts"] if m["name"] == "bases"]
        self.assertEqual(bases, [{"name": "bases", "mountPath": "/opt/trivy-cache",
                                  "subPath": "current/trivy", "readOnly": True}])
        self.assertEqual(container["resources"]["requests"]["ephemeral-storage"], "768Mi")


class ImagenEnElAnalisis(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def test_vulnerabilidades_de_la_imagen_con_su_capacidad(self):
        eid = data.create("demo", "normal", checks=["image"])
        data.store_result(eid, "trivy-image", json.dumps({"SchemaVersion": 2, "Results": [{
            "Target": "omega-imagen.tar (debian 12.5)", "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.0.1",
                "FixedVersion": "3.0.2", "Severity": "HIGH"}]}]}).encode())
        result = analisis.analyze(eid, enrich=False)
        [finding] = result["findings"]
        self.assertEqual((finding["engine"], finding["capability"], finding["severity"]),
                         ("trivy-image", "Imagen", "alta"))


if __name__ == "__main__":
    unittest.main()
