"""Conciliación con evidencia de release aportada por el operador autenticado."""
import hashlib
import json
import re


def schema(con):
    con.execute("""CREATE TABLE IF NOT EXISTS runtime_traces (
        digest TEXT PRIMARY KEY, evaluation TEXT NOT NULL, execution TEXT NOT NULL,
        evidence TEXT NOT NULL, recorded_at TEXT NOT NULL)""")


def reconcile(con, payload, at):
    contract = payload.get("contract")
    actual = payload.get("runtime")
    exe = payload.get("execution")
    if not isinstance(contract,dict) or contract.get("schema") != "omega.runtime.v1" or not isinstance(actual,dict):
        raise ValueError("Contrato o evidencia de runtime inválidos")
    if not re.fullmatch(r"ev-[a-f0-9]{20}",str(contract.get("evaluation",""))):
        raise ValueError("Evaluación inválida")
    row = con.execute("SELECT scope,state,evidence_sha256 FROM executions WHERE id=?", (exe,)).fetchone()
    if not row or actual.get("namespace") not in json.loads(row["scope"]):
        raise ValueError("La ejecución ARGUS no corresponde al namespace observado")
    for key in ("environment","namespace","workload","container","pod_uid"):
        if not isinstance(actual.get(key),str) or not 0 < len(actual[key]) <= 250:
            raise ValueError("Falta contexto de ejecución: "+key)
    observed = actual.get("image_digest")
    ref = actual.get("revision")
    wanted = contract.get("commit")
    for commit in (ref,wanted):
        if commit is not None and not re.fullmatch("[a-f0-9]{40}",str(commit)):
            raise ValueError("Commit inválido")
    if observed is not None and not re.fullmatch(r"sha256:[a-f0-9]{64}",str(observed)):
        raise ValueError("Digest inválido")
    status = "sin_evidencia"
    repo = contract.get("repository")
    if (wanted and ref and observed and repo and actual.get("repository") and row["state"]=="succeeded"
            and row["evidence_sha256"] and contract.get("state")=="succeeded" and contract.get("artifacts")):
        status = "coincide" if ref==wanted and actual["repository"]==repo else "desviación"
    evidence = {"contract":contract,"runtime":actual,"execution":exe,"argus_sha256":row["evidence_sha256"],
                "status":status,"provenance":"Contrato y metadatos OCI aportados por operador; evidencia ARGUS por namespace"}
    body=json.dumps(evidence,ensure_ascii=False,sort_keys=True,separators=(",",":"))
    digest=hashlib.sha256(body.encode()).hexdigest()
    con.execute("INSERT OR IGNORE INTO runtime_traces VALUES(?,?,?,?,?)",
                (digest,contract["evaluation"],exe,body,at))
    return {"sha256":digest,**evidence}
