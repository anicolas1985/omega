"use strict";

const gateLabels={approved:"Aprobada",not_approved:"No aprobada",incomplete:"Incompleta",running:"En curso"};
let pipelineRows=[], pipelineTimer, pipelineVersion=0;
const pipelineKey=row=>row.repository_id||row.source_name||"";
const pipelineBranch=row=>row.branch||"";
function pipelineError(error){el("pipeline-message").textContent=error.message;}
function closePipeline(){
  ++pipelineVersion;clearTimeout(pipelineTimer);
  el("pipeline-token-output").replaceChildren();
  el("pipeline-token-output").hidden=true;
}
async function openPipeline(){
  const version=++pipelineVersion;
  clearTimeout(pipelineTimer);
  const result=await api("/api/v3/pipeline");
  if(version!==pipelineVersion)return;
  pipelineRows=result.evaluations;
  const options=new Map(pipelineRows.map(row=>[pipelineKey(row),row.repository||row.source_name||"Sin repositorio"]));
  setOptions("pipeline-repository",[...options].map(([key,title])=>[title,key]));
  const repos=(catalogData?.nodes||[]).filter(n=>n.kind==="repository");
  setOptions("pipeline-token-repository",repos.map(n=>[fullName(n.id),n.id]));
  const actions=el("pipeline-token-actions");
  actions.replaceChildren();
  if(canConfigure&&repos.length){
    for(const [verb,label] of [["rotate","Generar o rotar token"],["revoke","Revocar token"]]){
      actions.append(action(label,async()=>{
        if(!await confirmar(verb==="rotate"?"¿Generar un token e invalidar el anterior?":"¿Revocar el token de este repositorio?",verb==="rotate"?"Generar token":"Revocar token",true))return;
        const repo=el("pipeline-token-repository").value;
        const response=await post("/api/v3/pipeline-token",{repository:repo,action:verb});
        if(el("pipeline").hidden||el("pipeline-ci").hidden||el("pipeline-token-repository").value!==repo)return;
        const out=el("pipeline-token-output");
        out.replaceChildren();
        out.hidden=!response.token;
        if(response.token)out.append(node("code",response.token),
          action("Copiar token",()=>navigator.clipboard.writeText(response.token)));
        el("pipeline-message").textContent=response.token?"Token generado. Copialo antes de salir.":"Token revocado.";
      }));
    }
  }else actions.append(node("p",repos.length?"La gestión de tokens requiere permiso de Ajustes.":"Agregá un repositorio al catálogo para emitir su token."));
  choosePipelineBranch();
}
function choosePipelineBranch(){
  const branches=new Set(pipelineRows.filter(row=>pipelineKey(row)===el("pipeline-repository").value).map(pipelineBranch));
  setOptions("pipeline-branch",[...branches].map(branch=>[branch||"Sin rama declarada",branch]));
  choosePipelineEvaluation();
}
function choosePipelineEvaluation(){
  const rows=pipelineRows.filter(row=>pipelineKey(row)===el("pipeline-repository").value&&pipelineBranch(row)===el("pipeline-branch").value);
  setOptions("pipeline-evaluation",rows.map(row=>[
    (row.revision?.slice(0,12)||"Sin commit Git")+" · "+localTime(row.created),row.id]));
  el("pipeline-history-title").textContent="Historial"+(el("pipeline-branch").value?" de "+el("pipeline-branch").value:" de la rama");
  const history=rows.slice(0,10).map(row=>{
    const badge=node("span","Consultando…");badge.className="gate-status";
    const detail=action("Ver resultado",()=>{el("pipeline-evaluation").value=row.id;return showPipelineResult();});
    if(row.id!==el("pipeline-evaluation").value)api("/api/evaluations/"+row.id+"/gate")
      .then(gate=>{badge.dataset.gate=gate.status;badge.textContent=gateLabels[gate.status];})
      .catch(()=>{badge.textContent="Estado no disponible";});
    badge.dataset.evaluation=row.id;
    return [row.revision?.slice(0,12),localTime(row.created),badge,detail];
  });
  el("pipeline-history").replaceChildren(history.length?table(["Commit","Evaluada","Resultado",""],history):node("p","Sin evaluaciones en esta rama."));
  showPipelineResult().catch(pipelineError);
}
function evidenceLink(control){
  if(control.first_finding)return link("Ver hallazgos","#evidencia/"+control.evaluation_id+"/"+control.first_finding);
  if(control.complete||control.status==="incomplete"||control.findings)return link("Ver evidencia",report(control.evaluation_id));
  return link("Ver ejecución","#live/"+control.evaluation_id);
}
async function showPipelineResult(){
  const version=++pipelineVersion;
  clearTimeout(pipelineTimer);
  const id=el("pipeline-evaluation").value,row=pipelineRows.find(row=>row.id===id);
  const outcome=el("pipeline-outcome"), controls=el("pipeline-controls");
  el("pipeline-profile").textContent=row?.profile?"Perfil: "+row.profile:"";
  outcome.removeAttribute("data-gate");
  controls.replaceChildren();
  el("pipeline-selectors").hidden=!pipelineRows.length;
  for(const k of ["pipeline-controls","pipeline-history"])el(k).closest("article").hidden=!row;
  outcome.replaceChildren(node("p",row?"Consultando evidencia…":"Todavía no hay resultados: aparecen cuando una evaluación lanzada desde el CI (o con un perfil que define qué bloquea) termina."));
  if(!row){outcome.append(action("Conectar el CI",()=>showPipelineTab(true)));return;}
  const gate=await api("/api/evaluations/"+id+"/gate");
  if(version!==pipelineVersion)return;
  outcome.dataset.gate=gate.status;
  const badge=el("pipeline-history").querySelector('[data-evaluation="'+id+'"]');
  if(badge){badge.dataset.gate=gate.status;badge.textContent=gateLabels[gate.status];}
  const header=node("div","");header.className="card-head";
  const status=node("h2",gateLabels[gate.status]);status.className="gate-status";
  header.append(status);
  if(gate.status!=="running")header.append(link("Abrir informe técnico",report(id)));
  outcome.replaceChildren(header);
  for(const c of gate.controls.filter(c=>c.blocking&&(c.findings||!c.complete)))
    outcome.append(node("p",c.engine+" · "+c.variant+" — "+(c.findings?c.findings+" hallazgos":c.status==="running"?"En ejecución":c.status==="incomplete"?"DAST experimental. Requiere revisión.":"Falta evidencia completa. Consultá el diagnóstico en el informe técnico.")));
  controls.replaceChildren(table(["Control","Variante","Política","Resultado","Evidencia"],gate.controls.map(c=>[
    c.engine,c.variant,c.blocking?"Bloqueante":"Informativa",
    c.findings?c.findings+" hallazgos":({running:"En curso",clear:"0 hallazgos",incomplete:"Requiere revisión",failed:c.blocking?"Falló (bloquea)":"Falló (informativa)"})[c.status],
    evidenceLink(c)
  ])));
  if(gate.status==="running"||gate.controls.some(c=>c.status==="running"))
    pipelineTimer=setTimeout(()=>showPipelineResult().catch(pipelineError),4000);
}
function showPipelineTab(ci){
  omegaTabs.mark(el("pipeline-result-tab"),!ci);omegaTabs.mark(el("pipeline-ci-tab"),ci);
  el("pipeline-result").setAttribute("role","tabpanel");el("pipeline-ci").setAttribute("role","tabpanel");
  el("pipeline-result").hidden=ci;el("pipeline-ci").hidden=!ci;
  if(!ci){
    el("pipeline-token-output").replaceChildren();el("pipeline-token-output").hidden=true;
  }
}
el("pipeline-repository").onchange=choosePipelineBranch;
el("pipeline-branch").onchange=choosePipelineEvaluation;
el("pipeline-evaluation").onchange=()=>showPipelineResult().catch(pipelineError);
omegaTabs.list(el("pipeline-result-tab").parentElement);omegaTabs.mark(el("pipeline-result-tab"),true);omegaTabs.mark(el("pipeline-ci-tab"),false);
el("pipeline-result-tab").onclick=()=>showPipelineTab(false);
el("pipeline-ci-tab").onclick=()=>showPipelineTab(true);
el("pipeline-token-repository").onchange=()=>{
  el("pipeline-token-output").replaceChildren();el("pipeline-token-output").hidden=true;
};
function pipelineExample(){
  const github=el("pipeline-platform").value==="GitHub Actions";
  const script=[
    "set -eu",
    "case \"$OMEGA_EVALUATION_ID\" in ev-*) ;; *) exit 3 ;; esac",
    "for attempt in $(seq 1 40); do",
    "  result=$(curl --fail --silent --show-error --max-time 5 \\",
    "    -H \"Authorization: Bearer $OMEGA_CI_TOKEN\" \\",
    "    \"${OMEGA_URL%/}/api/evaluations/$OMEGA_EVALUATION_ID/gate\") || exit 3",
    "  status=$(printf '%s' \"$result\" | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"status\"])') || exit 3",
    "  case \"$status\" in",
    "    approved) exit 0 ;;",
    "    not_approved) exit 1 ;;",
    "    incomplete) exit 2 ;;",
    "    running) sleep 3 ;;",
    "    *) exit 3 ;;",
    "  esac",
    "done",
    "exit 3"
  ];
  const prefix=github?["- name: Gate de OMEGA","  env:","    OMEGA_CI_TOKEN: ${{ secrets.OMEGA_CI_TOKEN }}","  run: |"]:
    ["omega_gate:","  script:","    - |"];
  el("pipeline-ci-example").textContent=[...prefix,...script.map(line=>(github?"    ":"      ")+line)].join("\n");
}
el("pipeline-platform").onchange=pipelineExample;
pipelineExample();
el("pipeline-copy").append(action("Copiar configuración",async()=>{
  await navigator.clipboard.writeText(el("pipeline-ci-example").textContent);
  el("pipeline-message").textContent="Configuración copiada.";
}));
