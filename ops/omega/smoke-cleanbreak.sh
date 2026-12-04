#!/usr/bin/env bash
# Smoke E2E sin permisos adicionales ni publicación pública.
set -Eeuo pipefail
SMOKE_START=$SECONDS
CTX=k3d-security-lab
[[ "$(hostname -s)" == "ganimede" ]] || exit 2
k() { kubectl --context "$CTX" "$@"; }
PHASE=rollout
DETAIL=""
WORK=""
PFPID=""
CHECK_PID=""
SMOKE_USERS_STARTED=no

finish_smoke() {
  local status="$1"
  if (( status != 0 )); then
    OMEGA_SMOKE_PHASE="$PHASE" python3 "$(dirname "$0")/smoke-diagnostics.py" \
      "$status" "$((SECONDS - SMOKE_START))" <<< "$DETAIL" || true
  fi
  if [[ -n "$CHECK_PID" ]]; then kill "$CHECK_PID" 2>/dev/null || true; fi
  if [[ "$SMOKE_USERS_STARTED" == yes ]]; then disable_smoke_users; fi
  if [[ -n "$PFPID" ]]; then kill "$PFPID" 2>/dev/null || true; fi
  if [[ -n "$WORK" ]]; then rm -rf -- "$WORK"; fi
  exit "$status"
}
trap 'finish_smoke "$?"' EXIT
trap 'exit 143' TERM
# Usuarios descartables del smoke: contraseña aleatoria por stdin, desactivados al terminar.
ensure_user() {
  python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$WORK/$1.pw"
  k -n omega-system exec -i deploy/omega-v2-core -- python3 -m omega.auth asegurar "$1" "$2" < "$WORK/$1.pw" >/dev/null
  python3 - "$1" "$WORK/$1.pw" > "$WORK/$1.login" <<'PY'
import json, sys
print(json.dumps({"username": sys.argv[1], "password": open(sys.argv[2]).read().strip()}))
PY
  curl --noproxy '*' -fsS -c "$WORK/$1.jar" -X POST "$BASE/api/session" \
    -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' --data @"$WORK/$1.login" >/dev/null
  rm -f "$WORK/$1.login"
}
disable_smoke_users() {
  for u in smoke.analista smoke.revisor; do
    k -n omega-system exec deploy/omega-v2-core -- python3 -m omega.auth desactivar "$u" >/dev/null 2>&1 || true
  done
}
as_user() { local who="$1"; shift; curl --noproxy '*' -fsS -b "$WORK/$who.jar" "$@"; }
post_as() { local who="$1" path="$2" body="${3:-}"; [[ -n "$body" ]] || body='{}'; as_user "$who" -X POST "$BASE$path" \
  -H 'X-OMEGA-CSRF: 1' -H 'Content-Type: application/json' -d "$body"; }

k -n omega-system rollout status deployment/omega-v2-core --timeout=120s
k -n omega-system rollout status deployment/omega-v2-worker --timeout=120s
# El smoke usa un port-forward temporal en loopback.
PHASE=conexion-local
LOCAL_PORT=18182
BASE="http://127.0.0.1:$LOCAL_PORT"
WORK="$(mktemp -d)"
k -n omega-system port-forward --address 127.0.0.1 svc/omega-v2-core "$LOCAL_PORT:8080" > "$WORK/port-forward.log" 2>&1 &
PFPID=$!
READY=no
for _ in $(seq 1 20); do
  if curl --noproxy '*' -fsS --max-time 3 "$BASE/salud" >/dev/null 2>&1; then READY=yes; break; fi
  sleep 2
done
[[ "$READY" == yes ]] || { echo "El port-forward del smoke no responde" >&2; exit 2; }

PHASE=sesion-e-interfaz
PAGE="$(curl --noproxy '*' -fsS "$BASE/v3")"
[[ "$PAGE" == *'id="login"'* && "$PAGE" == *'id="arch-canvas"'* && "$PAGE" == *'id="history"'* ]] || {
  echo "ERROR: a la interfaz OMEGA le falta el ingreso, la arquitectura o el historial" >&2; exit 2; }
[[ "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' "$BASE/api/v3/overview")" == 401 ]] || {
  echo "ERROR: el Core entrega datos sin sesión" >&2; exit 2; }
SMOKE_USERS_STARTED=yes
ensure_user smoke.analista analista
ensure_user smoke.revisor revisor
as_user smoke.analista "$BASE/api/session" | python3 -c 'import json,sys; assert json.load(sys.stdin)["role"] == "analista"'
as_user smoke.analista "$BASE/api/catalog" | python3 -c 'import json,sys; assert isinstance(json.load(sys.stdin)["nodes"], list)'
curl --noproxy '*' -fsS "$BASE/api/version" | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["major"] == 3 and v["release"] != "development"'
as_user smoke.analista "$BASE/api/v3/backlog" | python3 -c 'import json,sys;assert isinstance(json.load(sys.stdin)["items"],list)'
as_user smoke.analista "$BASE/v3" | python3 -c 'import sys
page=sys.stdin.read()
assert "coverage-backlog" in page and "plan-gaps" in page and "/v2" not in page
# Revisión SAE y excepciones se retiraron con el desacople: la pantalla no las muestra.
assert "id=\"revision\"" not in page and "id=\"excepciones\"" not in page and "decision-history" not in page'
PHASE=evaluacion-completa
POD_RV="$(k -n omega-exec get pods -o jsonpath='{.metadata.resourceVersion}')"
REQUEST="$(as_user smoke.analista "$BASE/api/v3/controls" | python3 -c 'import json,sys
rows=json.load(sys.stdin)["controls"]
assert {c["motor"] for c in rows if c["group"]=="SCA"}=={"trivy","osv","grype"} and all(c["applicability"] for c in rows)
# El repositorio demo incluye un Dockerfile y un módulo Terraform.
fixture_checkov={"checkov-dockerfile","checkov-terraform"}
checks=[c["id"] for c in rows if c["motor"]!="checkov" or c["id"] in fixture_checkov]
assert fixture_checkov | {"sbom","sca","sast","iac"} <= set(checks)
assert {c["motor"] for c in rows if c["id"] in checks} == {c["motor"] for c in rows}
print(json.dumps({"input_id":"demo","priority":"normal","checks":checks}))')"
SCAN_START=$SECONDS
EID="$(post_as smoke.analista /api/evaluations "$REQUEST" \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')"
echo "Smoke OMEGA v2: evaluación $EID"
python3 "$(dirname "$0")/check-ephemeral-pods.py" "$EID" "$POD_RV" &
CHECK_PID=$!
ENGINES="$(as_user smoke.analista "$BASE/api/evaluations/$EID" | python3 -c 'import json,sys;print(" ".join(json.load(sys.stdin)["motors"]))')"
EXPECTED="$(wc -w <<< "$ENGINES" | tr -d ' ')"
[[ "$EXPECTED" -ge 2 ]] || { echo "El Core no publica motores habilitados" >&2; exit 2; }
echo "Motores esperados ($EXPECTED): $ENGINES"
PASSED=no
for _ in $(seq 1 360); do
  DETAIL="$(as_user smoke.analista "$BASE/api/evaluations/$EID")"
  RESULT="$(printf '%s' "$DETAIL" | python3 -c 'import json,sys;v=json.load(sys.stdin);print(v["state"]+"|"+str(len(v["artifacts"])))')"
  echo "Estado: $RESULT"
  if [[ "$RESULT" == "succeeded|$EXPECTED" ]]; then
    python3 -c 'import json,sys
ev=json.load(sys.stdin)
assert ev["requested_by"] == "smoke.analista"
scans=[t for t in ev["tasks"] if t["stage"]=="scan" and t["state"]=="succeeded"]
assert {t["motor"] for t in scans} == set(ev["motors"])
for task in scans:
    record=task["execution_details"]
    assert record["command"] and "@sha256:" in record["image"] and record["uid"]==10001
print("Comando, imagen y UID verificados en", len(scans), "Jobs de escaneo")' <<< "$DETAIL"
    for engine in $ENGINES; do
      as_user smoke.analista "$BASE/api/evaluations/$EID/artifacts/$engine" >/dev/null
    done
    echo "OMEGA: E2E aprobado, $EXPECTED artefactos recuperados ($ENGINES)"
    PASSED=yes
    break
  fi
  case "$RESULT" in failed\|*|cancelled\|*|timed_out\|*|partial\|*|blocked\|*)
    echo "E2E falló: $RESULT" >&2
    exit 2 ;;
  esac
  sleep 5
done
[[ "$PASSED" == yes ]] || { echo "E2E agotó espera sin los $EXPECTED artefactos" >&2; exit 2; }

PHASE=verificacion-pods
wait "$CHECK_PID"
CHECK_PID=""
SCAN_SECONDS=$((SECONDS - SCAN_START))

PHASE=aislamiento-de-red
echo "== Prueba de aislamiento real de egress en omega-exec =="
CORE_IP="$(k -n omega-system get service omega-v2-core -o jsonpath='{.spec.clusterIP}')"
IMAGE="$(k -n omega-system get deployment omega-v2-core -o jsonpath='{.spec.template.spec.containers[0].image}')"
[[ "$CORE_IP" =~ ^[0-9.]+$ && "$IMAGE" == ghcr.io/anicolas1985/omega-v2-backend@sha256:* ]] || exit 2
PROBE=omega-v2-network-deny-smoke
k -n omega-exec delete job "$PROBE" --ignore-not-found=true --wait=true >/dev/null
cat <<YAML | k -n omega-exec apply -f -
apiVersion: batch/v1
kind: Job
metadata:
  name: $PROBE
  namespace: omega-exec
  labels:
    app.kubernetes.io/part-of: omega-v2-test
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 120
  ttlSecondsAfterFinished: 300
  template:
    metadata:
      labels:
        app.kubernetes.io/part-of: omega-v2-test
        omega-role: scanner
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      imagePullSecrets:
        - name: omega-ghcr
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: probe
          image: $IMAGE
          command:
            - python3
            - -c
            - |
              import socket
              for target, port in [("$CORE_IP", 8080), ("1.1.1.1", 443)]:
                  try:
                      socket.create_connection((target, port), timeout=3).close()
                  except OSError:
                      pass
                  else:
                      raise SystemExit("ERROR: scanner puede conectarse a " + target)
              print("Scanner sin acceso a red interna ni externa: verificado")
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: ["ALL"]}
          resources:
            requests: {cpu: 30m, memory: 64Mi}
            limits: {cpu: 100m, memory: 128Mi}
YAML
if ! k -n omega-exec wait --for=condition=complete "job/$PROBE" --timeout=150s; then
  k -n omega-exec describe job "$PROBE" || true
  k -n omega-exec logs "job/$PROBE" --tail=60 || true
  exit 2
fi
k -n omega-exec logs "job/$PROBE" --tail=15
k -n omega-exec delete job "$PROBE" --wait=true
PHASE=informes
as_user smoke.analista "$BASE/api/evaluations/$EID/normalized" | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["status"] == "completa", (v["not_evaluated"], v["limitations"])'
echo "== Informes por evaluación (HTML, PDF y JSON); la aprobación de informes está en DefectDojo =="
for report in ejecutivo tecnico remediacion; do
  as_user smoke.analista "$BASE/api/evaluations/$EID/reports/$report" | grep 'GENERADO POR OMEGA' >/dev/null
  as_user smoke.analista "$BASE/api/evaluations/$EID/reports/$report?format=json" \
    | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["report_type"] == sys.argv[1] and "approval" not in v' "$report"
done
as_user smoke.revisor -o "$WORK/informe.pdf" "$BASE/api/evaluations/$EID/reports/ejecutivo?format=pdf"
[[ "$(head -c 8 "$WORK/informe.pdf")" == "%PDF-1.4" ]] || { echo "ERROR: PDF inválido" >&2; exit 2; }
# El circuito editorial ya no existe: crear un borrador tiene que dar 404.
[[ "$(as_user smoke.analista -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/evaluations/$EID/reports/ejecutivo/drafts" \
  -H 'X-OMEGA-CSRF: 1')" == 404 ]] || { echo "ERROR: el circuito editorial sigue publicado" >&2; exit 2; }
echo "Informes ejecutivo, técnico y de remediación entregados en HTML, PDF y JSON"
# Crear y despachar una evaluación de la agenda con los mismos endpoints que la interfaz.
PHASE=agenda
DETAIL=""
SCHEDULE_START=$SECONDS
schedule_payload="$(python3 -c 'import json,datetime as d
due=d.datetime.now(d.timezone.utc)+d.timedelta(seconds=8)
print(json.dumps(dict(input_id="demo",checks=["sast"],source_policy="snapshot",control_policy="pinned",cadence="once",due=due.isoformat())))')"
schedule_id="$(post_as smoke.analista /api/v3/schedules "$schedule_payload" | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')"
scheduled_run=""
for _ in $(seq 1 35); do
  scheduled_run="$(as_user smoke.analista "$BASE/api/v3/schedules" | python3 -c 'import json,sys
s=next(i for i in json.load(sys.stdin)["items"] if i["id"]==sys.argv[1])
assert s["state"]!="paused",s["note"]
print(s["last_run"] or "")' "$schedule_id")"
  [[ -n "$scheduled_run" ]] && break
  sleep 3
done
test -n "$scheduled_run"
for _ in $(seq 1 180); do
  DETAIL="$(as_user smoke.analista "$BASE/api/evaluations/$scheduled_run")"
  state="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["state"])' <<< "$DETAIL")"
  case "$state" in queued|running) sleep 3 ;; *) break ;; esac
done
python3 -c 'import json,sys
v=json.load(sys.stdin);assert v["state"]=="succeeded" and v["artifacts"] and v["requested_by"]=="smoke.analista",v["note"]
print("Evaluación programada verificada",v["id"])' <<< "$DETAIL"
SCHEDULE_SECONDS=$((SECONDS - SCHEDULE_START))
LIBRARY_START=$SECONDS
# Probar una edición sin guardarla, mediante el mismo endpoint que usa la biblioteca.
for control in sast scorecard; do
  PHASE="biblioteca-$control"
  DETAIL=""
  base_cmd="$(as_user smoke.analista "$BASE/api/v3/controls" | python3 -c 'import json,sys
print(next(c["base"] for c in json.load(sys.stdin)["controls"] if c["id"]==sys.argv[1]))' "$control")"
  if [[ "$control" == sast ]]; then candidate="${base_cmd% /repo} --jobs 1 /repo"; else candidate="timeout 300 $base_cmd"; fi
  payload="$(python3 -c 'import json,sys;print(json.dumps({"command":sys.argv[1]}))' "$candidate")"
  test_id="$(post_as smoke.analista "/api/v3/controls/$control/test" "$payload" | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')"
  for _ in $(seq 1 180); do
    DETAIL="$(as_user smoke.analista "$BASE/api/evaluations/$test_id")"
    state="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["state"])' <<< "$DETAIL")"
    case "$state" in queued|running) sleep 3 ;; *) break ;; esac
  done
  python3 -c 'import json,sys
v=json.load(sys.stdin)
assert v["state"]=="succeeded" and v["artifacts"], (v["state"],v["note"])
scan=next(t for t in v["tasks"] if t["stage"]=="scan")
assert scan["execution_details"]["command"]==sys.argv[1]
print("Prueba de biblioteca aprobada:",v["id"],scan["execution_details"]["command"])' "$candidate" <<< "$DETAIL"
done
LIBRARY_SECONDS=$((SECONDS - LIBRARY_START))
PHASE=inteligencia-e-informe
echo "== Inteligencia KEV/EPSS en línea (solo Core, salida limitada por Cilium) =="
# La sincronización de inteligencia corre en el Core. Registrar su estado al
# terminar las pruebas funcionales, sin esperar una actualización externa.
INTEL="$(as_user smoke.analista "$BASE/api/settings/inteligencia")"
python3 - "$INTEL" <<'PY'
import json, sys
v = json.loads(sys.argv[1]); kev = v.get("kev") or {}; epss = v.get("epss") or {}
if kev.get("ok"):
    print("KEV en línea: %s registros (%s) · EPSS: %s" % (kev.get("items"), kev.get("detail"), epss.get("detail", "sin CVE para consultar")))
else:
    print("ADVERTENCIA: el Core no pudo consultar KEV en línea:", kev.get("detail") or "sin intento registrado",
          "· la priorización queda solo por severidad hasta que haya salida a www.cisa.gov/api.first.org")
PY
SMOKE_SECONDS=$((SECONDS - SMOKE_START))
printf 'Duración E2E de OMEGA: %ss total · %ss evaluación completa · %ss agenda · %ss biblioteca\n' \
  "$SMOKE_SECONDS" "$SCAN_SECONDS" "$SCHEDULE_SECONDS" "$LIBRARY_SECONDS"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  printf '### Duración del E2E\n\n- **%s s** total (%s s evaluación completa, %s s agenda, %s s biblioteca).\n' \
    "$SMOKE_SECONDS" "$SCAN_SECONDS" "$SCHEDULE_SECONDS" "$LIBRARY_SECONDS" >> "$GITHUB_STEP_SUMMARY"
fi
if [[ -n "${OMEGA_E2E_TIMINGS_FILE:-}" ]]; then
  {
    printf 'total_seconds,scan_seconds,schedule_seconds,library_seconds\n'
    printf '%s,%s,%s,%s\n' "$SMOKE_SECONDS" "$SCAN_SECONDS" "$SCHEDULE_SECONDS" "$LIBRARY_SECONDS"
  } > "$OMEGA_E2E_TIMINGS_FILE"
fi
echo "OMEGA: E2E, informes y denegación de red verificados"
