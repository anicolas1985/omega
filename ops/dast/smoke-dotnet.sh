#!/usr/bin/env bash
# Real ASP.NET Core application, restored and executed without network.
set -Eeuo pipefail
cd "$(dirname "$0")/../.."
image="$1"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
mkdir -m 0777 "$scratch/salida" "$scratch/deps"
cp -R tests/fixtures_dast_dotnet "$scratch/repo"
cat > "$scratch/repo/omega-semgrep.sarif" <<'JSON'
{"runs":[{"results":[{"ruleId":"omega-csharp-flujo-xss","locations":[{"physicalLocation":{"artifactLocation":{"uri":"EcoController.cs"},"region":{"startLine":7}}}]}]}]}
JSON
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:rw,mode=1777,size=512m -v "$scratch/repo:/repo:ro" \
  -v "$scratch/deps:/deps:ro" -v "$scratch/salida:/salida" "$image"
python3 - "$scratch/salida/dast.json" <<'PYTHON'
import json
import sys
from pathlib import Path
result = json.loads(Path(sys.argv[1]).read_text())
print(json.dumps(result["resumen"]))
assert result["sellado"] and result["resultados"][0]["estado"] == "validado", result
PYTHON
