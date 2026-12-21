#!/usr/bin/env python3
"""Genera infra/overlays/desa/omega-desa.yaml: copia de omega-system y omega-exec para el entorno de desarrollo.

Los manifiestos de producción llevan escritos los namespaces (también dentro de textos, p. ej. system:serviceaccount:...),
así que un `namespace:` de Kustomize no basta. Se renderiza la base y se renombra de forma consistente:
  omega-system -> omega-system-desa, omega-exec -> omega-exec-desa,
  y los recursos de alcance global (políticas de admisión) con sufijo -desa para no pisar los de producción.
Uso: python3 ops/desa/generar-overlay-desa.py [--verificar]   (--verificar falla si el archivo está desactualizado)
"""
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
SALIDA = RAIZ / "infra/overlays/desa/omega-desa.yaml"
TLS_ACME = SALIDA.with_name("tls-acme.json")
SECRET_ACME = "omega-tls-acme"
NAMESPACE_DESA = "omega-system-desa"
ETIQUETA_DNS = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
BASES = ("omega-system", "omega-exec")
# Nombres de recursos de alcance global (o que los referencian): único por clúster, hay que distinguirlos.
GLOBALES = ("omega-core-tokens", "omega-worker-jobs", "omega-worker-bases-jobs")
CABECERA = """# GENERADO por ops/desa/generar-overlay-desa.py. No editar a mano: cambiar la base y regenerar.
# Entorno de desarrollo (rama desa): namespaces omega-system-desa y omega-exec-desa, publicado por el entrypoint "desa" (:8443) y en /desa/omega del host de prod.
# Usa su propio PVC de estado. Los Secrets (omega-registry, omega-auth, omega-tls, ...) deben existir en omega-system-desa.
"""

# Consola v1 (§2): /desa/omega en el mismo host y puertos que /omega (prod).
RUTA_COMPARTIDA = """---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: omega-ruta-compartida
  namespace: omega-system-desa
  annotations:
    traefik.ingress.kubernetes.io/router.entrypoints: web,websecure
spec:
  tls:
  - secretName: omega-tls
  rules:
  - http:
      paths:
      - backend:
          service:
            name: omega-core
            port:
              number: 8080
        path: /desa/omega
        pathType: Prefix
"""


def renderizar():
    docs = []
    for base in BASES:
        r = subprocess.run(["kubectl", "kustomize", str(RAIZ / "infra/k8s" / base)], capture_output=True, text=True, check=True)
        docs.append(r.stdout.strip())
    return "\n---\n".join(docs) + "\n"


def sin_higiene(texto):
    """omega-hygiene (limpieza) no se duplica en desarrollo: se descartan los bindings que dan permisos a su ServiceAccount de producción."""
    docs = [d for d in texto.split("\n---\n") if "namespace: omega-hygiene" not in d]
    return "\n---\n".join(docs)


def transformar(texto):
    for g in GLOBALES:
        texto = texto.replace(g, g + "-desa")
    texto = texto.replace("omega-system", "omega-system-desa").replace("omega-exec", "omega-exec-desa")
    marca = "- name: OMEGA_ENTORNO\n          value: prod"
    assert texto.count(marca) == 1, "No se encontró OMEGA_ENTORNO en el Core"
    texto = texto.replace(marca, "- name: OMEGA_ENTORNO\n          value: desa")
    for antes, despues in (("- name: OMEGA_PREFIJO\n          value: /omega", "- name: OMEGA_PREFIJO\n          value: /desa/omega"),
                           ("path: /omega\n", "path: /desa/omega\n")):
        assert texto.count(antes) == 1, "No se encontró " + antes
        texto = texto.replace(antes, despues)
    # El Ingress de desarrollo responde completo en el entrypoint "desa"; en el 80/443 de producción, solo /desa/omega.
    prod = "traefik.ingress.kubernetes.io/router.entrypoints: web,websecure"
    assert texto.count(prod) == 1, "No se encontró la anotación de entrypoint del Ingress de OMEGA"
    return texto.replace(prod, "traefik.ingress.kubernetes.io/router.entrypoints: desa") + RUTA_COMPARTIDA


def _dns_subdominio(valor):
    return (isinstance(valor, str) and 1 <= len(valor) <= 253
            and all(ETIQUETA_DNS.fullmatch(etiqueta) for etiqueta in valor.split(".")))


def cargar_acme(ruta: Path):
    """Solo material no sensible. Sin configuración, el overlay es idéntico al actual."""
    if not ruta.exists():
        return None
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    if not isinstance(datos, dict) or set(datos) != {"host", "cluster_issuer", "activar_en_ingress"}:
        raise ValueError("tls-acme.json requiere host, cluster_issuer y activar_en_ingress.")
    host = datos["host"]
    if (not _dns_subdominio(host) or "." not in host or host.endswith(
            (".localhost", ".local", ".internal", ".test", ".invalid", ".example", ".home.arpa"))
            or any(host == dominio or host.endswith("." + dominio)
                   for dominio in ("example.com", "example.net", "example.org"))):
        raise ValueError("host debe ser un FQDN controlado, sin esquema, puerto ni comodín.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Este modo ACME DNS-01 requiere un FQDN; no admite direcciones IP.")
    if not _dns_subdominio(datos["cluster_issuer"]) or type(datos["activar_en_ingress"]) is not bool:
        raise ValueError("cluster_issuer debe ser un nombre válido y activar_en_ingress un booleano.")
    return datos


def configurar_acme(manifiesto: str, config: dict | None) -> str:
    if config is None:
        return manifiesto
    host = config["host"]
    if config["activar_en_ingress"]:
        docs = manifiesto.split("\n---\n")
        candidatos = [i for i, d in enumerate(docs) if all(
            c in d.split("\nspec:\n", 1)[0] for c in
            ("\nkind: Ingress\n", "\n  name: omega\n", f"\n  namespace: {NAMESPACE_DESA}",
             "traefik.ingress.kubernetes.io/router.entrypoints: desa"))]
        if len(candidatos) != 1:
            raise ValueError("No se encontró exactamente un Ingress directo de DESA para TLS.")
        i = candidatos[0]
        for antes, despues in (
            (r"(?m)^  - secretName: omega-tls$", f"  - hosts:\n    - {host}\n    secretName: {SECRET_ACME}"),
            (r"(?m)^  rules:\n  - http:$", f"  rules:\n  - host: {host}\n    http:"),
        ):
            docs[i], cambios = re.subn(antes, lambda _: despues, docs[i])
            if cambios != 1:
                raise ValueError("Cambió la estructura del Ingress directo; revisar el parche TLS de DESA.")
        manifiesto = "\n---\n".join(docs)
    certificado = {
        "apiVersion": "cert-manager.io/v1",
        "kind": "Certificate",
        "metadata": {"name": SECRET_ACME, "namespace": NAMESPACE_DESA},
        "spec": {
            "secretName": SECRET_ACME,
            "dnsNames": [host],
            "issuerRef": {"group": "cert-manager.io", "kind": "ClusterIssuer", "name": config["cluster_issuer"]},
            "privateKey": {"rotationPolicy": "Always"},
        },
    }
    # Un documento JSON también es un manifiesto YAML válido. El generador sigue sin dependencias externas.
    return manifiesto.rstrip() + "\n---\n" + json.dumps(certificado, indent=2) + "\n"



def main():
    nuevo = CABECERA + sin_higiene(transformar(renderizar()))
    assert "omega-hygiene" not in nuevo, "quedó una referencia a omega-hygiene (producción)"
    for residuo in ("omega-system", "omega-exec"):
        assert residuo not in nuevo.replace("omega-system-desa", "").replace("omega-exec-desa", ""), "queda " + residuo
    try:
        nuevo = configurar_acme(nuevo, cargar_acme(TLS_ACME))
    except ValueError as exc:
        sys.exit(f"Configuración TLS de DESA inválida: {exc}")
    if "--verificar" in sys.argv:
        if not SALIDA.exists() or SALIDA.read_text() != nuevo:
            sys.exit("infra/overlays/desa/omega-desa.yaml está desactualizado: ejecutá ops/desa/generar-overlay-desa.py")
        return
    SALIDA.parent.mkdir(parents=True, exist_ok=True)
    SALIDA.write_text(nuevo)
    print("escrito", SALIDA.relative_to(RAIZ))


if __name__ == "__main__":
    main()
