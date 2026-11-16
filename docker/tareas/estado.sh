#!/usr/bin/env bash
# Resumen del servicio: versión, tokens, bases y últimas corridas.
# Uso:  docker compose exec omega omega estado
set -uo pipefail
DATOS="${OMEGA_DATOS:-/datos}"
APP="${SECOPS_APP:-/opt/secops/app}"

echo "Omega $(cat "$APP/VERSION" 2>/dev/null || echo '?')"
for t in github defectdojo; do
  if [ -s "/run/secrets/$t" ] || [ -s "$DATOS/secretos/$t.token" ]; then echo "Token $t: cargado"; else echo "Token $t: falta"; fi
done
if [ -f "$DATOS/bases/bases.json" ]; then
  echo "Bases: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(("completas" if d.get("completo") else "INCOMPLETAS") + ", " + "actualizadas " + str(d.get("actualizado_utc", ""))[:16].replace("T", " ") + " UTC")' "$DATOS/bases/bases.json")"
  python3 - "$DATOS/bases/bases.json" <<'PY2'
import json, sys
eco = (json.load(open(sys.argv[1])).get("osv") or {}).get("ecosistemas") or {}
if eco:
    sin_base = [e for e, r in eco.items() if r.get("publicada") is False]
    malos = [e for e, r in eco.items() if not r.get("ok")]
    publicadas = len(eco) - len(sin_base)
    print(f"OSV offline: {publicadas - len(malos)} de {publicadas} ecosistemas al día"
          + (f" (sin actualizar: {', '.join(malos)})" if malos else "")
          + (f" (OSV no publica base para {', '.join(sin_base)})" if sin_base else ""))
PY2
else
  echo "Bases: todavía no se bajaron"
fi
echo "Últimas corridas:"
if [ -f "$DATOS/historial/corridas.jsonl" ]; then
  tail -n 5 "$DATOS/historial/corridas.jsonl" | python3 -c '
import json, sys
for linea in sys.stdin:
    c = json.loads(linea)
    r = "OK" if c["resultado"] == "ok" else "falló en " + str(c["paso_fallido"])
    print("  " + c["inicio"].replace("T", " ") + "  " + c["repo"] + "  " + r)'
else
  echo "  todavía ninguna"
fi
