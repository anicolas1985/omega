"""Materializa las reglas contenidas en los paquetes que descargó la versión instalada de Bearer."""
from pathlib import Path
import tarfile

output = Path("/opt/omega-bearer-rules")
output.mkdir()
count = 0
for archive in sorted(Path("/tmp/bearer-rules").glob("*.tar.gz")):
    with tarfile.open(archive, "r:gz") as package:
        for entry in package:
            name = Path(entry.name)
            if entry.isfile() and name.suffix in (".yml", ".yaml"):
                count += 1
                (output / f"{count}-{name.name}").write_bytes(package.extractfile(entry).read())
if not count:
    raise ValueError("No se encontraron reglas en los paquetes de Bearer")
