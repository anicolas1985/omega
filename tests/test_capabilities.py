import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from omega_v2 import catalog, data, engines
from omega_v2.v3 import control_library, source


class LibraryTest(unittest.TestCase):
    def test_profile_selection_from_source_to_worker(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            org = catalog.add("institution", "Demo")["id"]
            product = catalog.add("product", "Producto A", org)["id"]
            control_library.controls(["checkov-secrets"])
            with io.BytesIO() as buf:
                with zipfile.ZipFile(buf, "w") as repo:
                    repo.writestr("main.tf", 'resource "aws_s3_bucket" "demo" {}')
                inspected = source.inspect(buf.getvalue(), "application/zip")
            available = {row["id"] for row in inspected["checks"]}
            self.assertIn("checkov-terraform", available)
            self.assertNotIn("checkov-kubernetes", available)
            self.assertIn("checkov-secrets", available)
            selected = control_library.controls(["checkov-terraform"], product)
            checks = [c["id"] for c in selected if c["default"] and c["id"] in available]
            self.assertEqual(checks, ["checkov-terraform"])
            self.assertEqual([c["id"] for c in control_library.controls() if c["default"]], ["checkov-secrets"])
            data.create(inspected["input_id"], "normal", checks=checks)
            command = engines.scan_command("checkov", data.claim()["checks"])
            self.assertEqual(command[-2:], ["--framework", "terraform"])
            self.assertEqual(engines.scan_command("checkov", ["checkov"]), ["/opt/omega-scan","checkov"])
