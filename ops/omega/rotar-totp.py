#!/usr/bin/env python3
"""Rota la identidad age que cifra los secretos TOTP (users.totp_secret): descifra con la vieja y vuelve a cifrar
con la nueva, todo en una sola transacción (o se cambian todos o ninguno).

Sin --aplicar solo comprueba que todos se descifran con la identidad vieja y que quedarían bien con la nueva.
Hacer antes un respaldo de la base (docs/seguridad/rotacion-identidad-totp.md explica el orden completo).
Los secretos en claro no se tocan (se cifran solos cuando cada usuario ingresa). Nunca imprime secretos.

  OMEGA_DATA=/ruta/datos python3 ops/omega/rotar-totp.py --vieja identidad-vieja --nueva identidad-nueva [--aplicar]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RAIZ))
from omega import data, totp_secreto  # noqa: E402


def rotar(vieja: Path, nueva: Path, aplicar: bool) -> int:
    """Devuelve la cantidad de secretos rotados (o que se rotarían). Lanza NoDescifrable/SinCifrado si algo falla."""
    destino = totp_secreto.destinatario(nueva)
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        filas = con.execute("SELECT username,totp_secret FROM users WHERE totp_secret LIKE ?",
                            (totp_secreto.PREFIJO + "%",)).fetchall()
        cambios = []
        for fila in filas:
            claro = totp_secreto.descifrar(fila["totp_secret"], vieja)
            nuevo = totp_secreto.cifrar(claro, destino)
            if totp_secreto.descifrar(nuevo, nueva) != claro:
                raise totp_secreto.NoDescifrable("la identidad nueva no descifra lo que cifró")
            cambios.append((nuevo, fila["username"], fila["totp_secret"]))
        if not aplicar:
            con.execute("ROLLBACK")
            return len(cambios)
        for nuevo, usuario, anterior in cambios:
            con.execute("UPDATE users SET totp_secret=? WHERE username=? AND totp_secret=?", (nuevo, usuario, anterior))
        con.execute("COMMIT")
    return len(cambios)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--vieja", type=Path, required=True, help="identidad age que cifró los secretos actuales")
    ap.add_argument("--nueva", type=Path, required=True, help="identidad age nueva")
    ap.add_argument("--aplicar", action="store_true", help="escribir los cambios (sin esto solo comprueba)")
    args = ap.parse_args()
    try:
        n = rotar(args.vieja, args.nueva, args.aplicar)
    except (totp_secreto.NoDescifrable, totp_secreto.SinCifrado) as exc:
        print("No se rotó nada: %s" % exc, file=sys.stderr)
        return 1
    print(("Rotados %d secretos TOTP." if args.aplicar else "Se rotarían %d secretos TOTP (use --aplicar).") % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
