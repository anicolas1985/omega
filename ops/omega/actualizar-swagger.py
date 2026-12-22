"""Actualiza Swagger UI vendorizado desde npm (swagger-ui-dist), verificando la integridad publicada.

Uso: python3 ops/omega/actualizar-swagger.py [versión]   (sin versión: la última)
     python3 ops/omega/actualizar-swagger.py --verificar  (código 1 si hay una versión más nueva)
"""
import base64
import hashlib
import io
import json
import sys
import tarfile
import urllib.request
from pathlib import Path

VENDOR = Path(__file__).resolve().parents[2] / "omega/web/vendor/swagger-ui"
REGISTRO = "https://registry.npmjs.org/swagger-ui-dist/"
ARCHIVOS = ("LICENSE", "NOTICE", "package.json", "swagger-ui-bundle.js", "swagger-ui-bundle.js.LICENSE.txt",
            "swagger-ui.css")
NOTA = ("Copiados sin cambios desde el paquete verificado contra la integridad publicada por npm. "
        "Para actualizar: python3 ops/omega/actualizar-swagger.py [versión].")


def bajar(url, limite=50 * 1024 * 1024):
    with urllib.request.urlopen(url, timeout=60) as r:
        datos = r.read(limite + 1)
    if len(datos) > limite:
        raise SystemExit("Respuesta demasiado grande: " + url)
    return datos


def verificar_integridad(datos, integridad):
    algoritmo, esperado = integridad.split("-", 1)
    if algoritmo != "sha512" or base64.b64decode(esperado) != hashlib.sha512(datos).digest():
        raise SystemExit("El paquete no coincide con la integridad publicada por npm")


def instalar(version, meta):
    dist = meta["dist"]
    datos = bajar(dist["tarball"])
    verificar_integridad(datos, dist["integrity"])
    hashes = {}
    with tarfile.open(fileobj=io.BytesIO(datos), mode="r:gz") as tar:
        for nombre in ARCHIVOS:
            contenido = tar.extractfile("package/" + nombre).read()
            (VENDOR / nombre).write_bytes(contenido)
            hashes[nombre] = hashlib.sha256(contenido).hexdigest()
    origen = {"paquete": "swagger-ui-dist", "version": version, "licencia": meta.get("license", ""),
              "fuente": dist["tarball"], "integridad_npm": dist["integrity"], "nota": NOTA, "sha256": hashes}
    (VENDOR / "ORIGEN.json").write_text(json.dumps(origen, indent=2, ensure_ascii=False) + "\n")


def main(argv):
    indice = json.loads(bajar(REGISTRO))
    actual = json.loads((VENDOR / "ORIGEN.json").read_text())["version"]
    ultima = indice["dist-tags"]["latest"]
    if argv == ["--verificar"]:
        if ultima != actual:
            print(f"::warning::Swagger UI {ultima} disponible (vendorizado: {actual}). "
                  "Actualizar con python3 ops/omega/actualizar-swagger.py")
            return 1
        print(f"Swagger UI al día ({actual}).")
        return 0
    version = argv[0] if argv else ultima
    if version not in indice["versions"]:
        raise SystemExit("Versión inexistente en npm: " + version)
    instalar(version, indice["versions"][version])
    print(f"Swagger UI {actual} -> {version}. Corré tests/test_panel_api.py y revisá la consola.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
