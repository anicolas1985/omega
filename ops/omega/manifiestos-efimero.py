#!/usr/bin/env python3
"""Prepara los manifiestos de desa para el clúster efímero (kind) del smoke.

Parte de infra/overlays/desa/omega-desa.yaml (el mismo que despliega Argo CD en desa) y hace SOLO estas sustituciones,
todas visibles en la salida y documentadas en docs/RUNNER_OMEGA.md:
  1. Imagen del Core y del Worker: el digest exacto que propone `publicar` (las tres referencias a omega-backend).
  2. Se descartan los recursos que kind no puede correr: CiliumNetworkPolicy (no hay Cilium), Ingress (no hay Traefik)
     y NetworkPolicy (kindnet no aplica el default-deny con las excepciones de Cilium; sin ellas el Worker perdería la API).
  3. El Core arranca con OMEGA_INTELIGENCIA_FONDO=0: sin la salida limitada de Cilium no se consulta KEV/EPSS.
Todo lo demás queda igual: Deployments, RBAC, cuotas, PVC y las ValidatingAdmissionPolicy de los Jobs de motores.
Uso: manifiestos-efimero.py --digest sha256:<64 hex> [--origen RUTA] --salida RUTA
"""
import argparse
import re
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
ORIGEN = RAIZ / "infra/overlays/desa/omega-desa.yaml"
DESCARTADOS = ("CiliumNetworkPolicy", "Ingress", "NetworkPolicy")
IMAGEN = re.compile(r"(?P<repo>[a-z0-9][a-z0-9.:/_-]*/omega-backend)@sha256:[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
ENTORNO = "        - name: OMEGA_ENTORNO\n          value: desa\n"
SIN_INTELIGENCIA = ENTORNO + "        - name: OMEGA_INTELIGENCIA_FONDO\n          value: \"0\"\n"
KIND = re.compile(r"(?m)^kind: (\w+)$")


def transformar(texto: str, digest: str):
    """Devuelve (manifiesto, descartados, imagenes_reemplazadas)."""
    if not DIGEST.fullmatch(digest):
        raise ValueError("digest inválido")
    docs = texto.split("\n---\n")
    conservados, descartados = [], []
    for doc in docs:
        m = KIND.search(doc)
        if m and m.group(1) in DESCARTADOS:
            nombre = re.search(r"(?m)^  name: (\S+)$", doc)
            descartados.append(f"{m.group(1)}/{nombre.group(1) if nombre else '?'}")
        else:
            conservados.append(doc)
    salida = "\n---\n".join(conservados)
    salida, n = IMAGEN.subn(lambda m: f"{m.group('repo')}@{digest}", salida)
    if n != 3:
        raise ValueError(f"Se esperaban 3 referencias a omega-backend (Core, Worker y OMEGA_IMAGE); hay {n}")
    if salida.count(ENTORNO) != 1:
        raise ValueError("No se encontró OMEGA_ENTORNO=desa en el Core")
    salida = salida.replace(ENTORNO, SIN_INTELIGENCIA)
    for residuo in DESCARTADOS:
        if f"\nkind: {residuo}\n" in salida:
            raise ValueError(f"Quedó un {residuo}")
    return salida, descartados, n


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--digest", required=True)
    ap.add_argument("--origen", type=Path, default=ORIGEN)
    ap.add_argument("--salida", type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        salida, descartados, n = transformar(args.origen.read_text(encoding="utf-8"), args.digest)
    except ValueError as exc:
        sys.exit(f"manifiestos-efimero: {exc}")
    args.salida.write_text(salida, encoding="utf-8")
    print(f"manifiestos-efimero: {n} imágenes de omega-backend fijadas a {args.digest}")
    print(f"manifiestos-efimero: {len(descartados)} recursos descartados (kind no los soporta):")
    for d in descartados:
        print(f"  - {d}")


if __name__ == "__main__":
    main()
