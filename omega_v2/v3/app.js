"use strict";
const el=id=>document.getElementById(id);
const node=(tag,value)=>{const e=document.createElement(tag);e.textContent=value;return e;};
const link=(label,url)=>{const a=node("a",label);a.href=url;return a;};
const states={queued:"En cola",running:"En ejecución",succeeded:"Finalizada",partial:"Parcial",failed:"Fallida",cancelled:"Cancelada",blocked:"Bloqueada",interrupted:"Interrumpida",cleanup_failed:"Falló la limpieza",missing:"Sin evidencia",timed_out:"Tiempo agotado",cancelling:"Cancelando"};
const label=e=>[e.product,e.component,e.repository||e.source_name||e.id,e.branch,new Date(e.created).toLocaleString("es-AR")].filter(Boolean).join(" · ");
let preparedName="", inspectSequence=0, input=null, runs=[], summary="", timer, generation=0;
const error=e=>{el("error").textContent=e.message;};
async function api(path,options={}){
  const response=await fetch(path,{cache:"no-store",...options});
  const result=await response.json();
  if(response.status===401){el("workspace").hidden=true;el("login").hidden=false;}
  if(!response.ok)throw Error(result.error||"Falló la consulta");
  return result;
}
const post=(url,body)=>api(url,{method:"POST",headers:{"Content-Type":"application/json","X-OMEGA-CSRF":"1"},body:JSON.stringify(body)});
const report=id=>"/api/evaluations/"+encodeURIComponent(id)+"/reports/tecnico?format=v3";
let catalogData;
function fullName(id){
  const names=[];
  for(let n=catalogData.nodes.find(x=>x.id===id);n;n=catalogData.nodes.find(x=>x.id===n.parent_id))names.unshift(n.name);
  return names.join(" / ");
}
function setOptions(id,options){
  const select=el(id),old=select.value;
  select.replaceChildren(...options.map(([name,value])=>new Option(name,value)));
  if(options.some(([,value])=>value===old))select.value=old;
}
function parents(){
  const parent={product:"institution",component:"product",repository:"component"}[el("node-kind").value];
  el("parent-label").hidden=!parent;
  setOptions("node-parent",catalogData.nodes.filter(n=>n.kind===parent).map(n=>[fullName(n.id),n.id]));
}
function branchValue(){el("production").value=catalogData.production_branches[el("branch-repo").value]||"";}
async function loadCatalog(){
  catalogData=await api("/api/catalog");
  const options=kind=>catalogData.nodes.filter(n=>n.kind===kind).map(n=>[fullName(n.id),n.id]);
  setOptions("control-product",[["General",""],...options("product")]);
  setOptions("repo",[["Sin asociar",""],...options("repository")]);
  setOptions("branch-repo",options("repository"));setOptions("member-component",options("component"));parents();branchValue();
  const groups=catalogData.collections;
  el("group-names").replaceChildren(...groups.map(g=>new Option(g.name,g.name)));
  setOptions("view-scope",[["Todas las evaluaciones",""],["Elegir evaluaciones","selected"],["Ramas productivas declaradas","production"],...options("product").map(([name,id])=>["Producto · "+name,id]),...groups.map(g=>["Colección · "+g.name,g.id])]);
}
function filterDates(){
  const period=el("period").value;
  if(period==="custom")return {from:el("from-date").value,to:el("to-date").value};
  if(period==="all")return {};
  const today=new Date(Date.now()-3*3600000).toISOString().slice(0,10);
  return {to:today,from:new Date(Date.parse(today)-(Number(period)-1)*86400000).toISOString().slice(0,10)};
}
function alertContext(f){
  const observed=f.date?new Date(f.date).toLocaleString("es-AR",{dateStyle:"short",timeStyle:"short",timeZone:"America/Argentina/Buenos_Aires"})+" (AR)":"Sin fecha registrada";
  return ["Producto · "+(f.product||"Sin asignar"),"Rama · "+(f.branch||"Sin registrar"),"Fuente · "+f.source,"Detectado · "+observed];
}
function exploitSignal(f){
  const signals=[];
  if(f.en_kev)signals.push("Explotación conocida · CISA KEV");
  if(f.epss!=null)signals.push("EPSS "+new Intl.NumberFormat("es-AR",{style:"percent",maximumFractionDigits:3}).format(f.epss));
  return signals.join(" · ")||"Explotabilidad sin evaluar";
}
async function overview(){
  const scope=el("view-scope").value,seq=++generation,dates=filterDates();
  el("run-picker").hidden=scope!=="selected";
  el("from-label").hidden=el("to-label").hidden=el("period").value!=="custom";
  el("copy").disabled=true;
  const selected=[...el("reference").querySelectorAll(":checked")].map(x=>x.value);
  const title=el("view-scope").selectedOptions[0]?.text||"Todas las evaluaciones";
  const note=title+" · "+(dates.from||dates.to?[(dates.from||"Inicio"),(dates.to||"Hoy")].join(" a "):"Todo el historial");
  el("scope").textContent="Consultando evidencia…";
  let d;
  try{d=await post("/api/v3/dashboard",{scope,ids:selected,...dates});}
  catch(err){if(seq!==generation)return;el("scope").textContent=err.message;el("metrics").replaceChildren();el("latest-scan").hidden=true;el("priority-panel").hidden=true;el("dash-panels").hidden=true;el("findings").replaceChildren();return;}
  if(seq!==generation)return;
  el("priority-panel").hidden=false;el("dash-panels").hidden=false;
  el("scope").textContent=note+". Los hallazgos se cuentan por evaluación. Un hallazgo recurrente puede aparecer en varias.";
  el("findings-scope").textContent=note;
  el("metrics").replaceChildren();el("findings").replaceChildren();
  const stats=[["Evaluaciones",d.runs],["Con evidencia",d.with_evidence],["Hallazgos críticos",d.with_evidence?d.counts.critica||0:"—"],["Hallazgos altos",d.with_evidence?d.counts.alta||0:"—"]];
  summary=[note,...stats.map(([k,v])=>k+" · "+v)].join("\n");
  for(const [k,v] of stats){const box=node("div","");box.className="tarjeta compacta";box.append(node("span",k),node("h2",v));el("metrics").append(box);}
  el("copy").disabled=!d.runs;
  drawTrend(d.series);drawCoverage(d.with_evidence,d.runs);
  el("cover-label").textContent=d.runs?d.with_evidence+" con evidencia de "+d.runs+" evaluaciones":"Sin evaluaciones en el alcance";
  const latest=d.latest||d.recent[0],latestBox=el("latest-scan");latestBox.hidden=!latest;
  if(latest){latestBox.replaceChildren(node("h2",d.latest?"Última evaluación con evidencia":"Última evaluación del alcance"),node("strong",label(latest)),node("p",states[latest.state]||latest.state));
    latestBox.append(["succeeded","partial"].includes(latest.state)?link("Abrir informe técnico →",report(latest.id)):link("Ver evaluación","#live/"+latest.id));latestBox.append(link("Contrato para ARGUS","/api/evaluations/"+encodeURIComponent(latest.id)+"/runtime-contract"));}
  const profile=el("risk-profile");
  profile.replaceChildren(node("h3","Hallazgos por severidad"));
  const total=severities.reduce((sum,[key])=>sum+(d.counts[key]||0),0);
  for(const [key,name] of severities){
    const count=d.counts[key]||0, line=node("div",""), bar=document.createElement("meter");
    line.className="risk-band "+key;bar.min=0;bar.max=Math.max(total,1);bar.value=count;
    bar.setAttribute("aria-label",name);bar.setAttribute("aria-valuetext",d.with_evidence?count+" de "+total:"Sin evidencia");
    line.append(node("span",name),node("strong",d.with_evidence?count:"—"),bar);profile.append(line);
  }
  el("alerts").replaceChildren();
  for(const f of d.top){const title=f.priority+" · "+f.rule,detail=node("details","");
    detail.append(node("summary",title),node("p",exploitSignal(f)),node("p",alertContext(f).join("  |  ")),node("p",[f.source,f.path,f.line].filter(Boolean).join(" · ")),node("p",f.message),node("p",f.remediation||"Sin remediación informada por la herramienta."),link("Ver evidencia",evidenceUrl(f)));
    el("findings").append(detail);
    if(el("alerts").childElementCount<3){
      const row=node("div",""),signal=node("strong",exploitSignal(f));
      row.className="priority-alert";row.dataset.severity=f.severity;
      signal.className=f.en_kev?"signal kev":f.epss!=null?"signal epss":"signal";
      const meta=node("div","");meta.className="alert-meta";
      meta.append(...alertContext(f).map(value=>node("span",value)));
      row.append(node("b",f.priority),link(f.rule,evidenceUrl(f)),signal,meta);
      el("alerts").append(row);
      summary+="\n"+[title,signal.textContent,...alertContext(f)].join(" | ");
    }
  }
  if(!d.top.length){const msg=d.with_evidence?"Sin hallazgos en la evidencia del alcance.":d.runs?"Las evaluaciones seleccionadas todavía no tienen evidencia finalizada.":"No hay evaluaciones para esta selección.";
    el("alerts").textContent=el("findings").textContent=msg;}
  el("recent").replaceChildren(d.recent.length?table(["Repositorio","Estado","Fecha"],d.recent.map(e=>[["succeeded","partial"].includes(e.state)?link(e.repository||e.source_name,report(e.id)):link(e.repository||e.source_name,"#live/"+e.id),states[e.state]||e.state,dateLabel(e.created)])):node("p","Sin evaluaciones en el alcance."));
}
async function loadInventory(){
  const d=await api("/api/v3/overview?days=7");
  const repos=d.repositories;
  el("portfolio-inventory").replaceChildren();
  for(const r of repos){
    const box=node("details",""),engines=Object.entries(r.evidence);
    box.dataset.component=r.component_id;box.dataset.repo=r.id;
    box.append(node("summary",[r.product,r.component,r.name,r.branch||"Sin rama declarada",engines.length+" motores con evidencia"].join(" · ")));
    for(const [motor,e] of engines)box.append(link(motor+" · "+e.date,report(e.run)),node("br",""));
    if(canScan){const btn=node("button","Analizar este repositorio");btn.onclick=()=>{el("repo").value=r.id;el("branch").value=r.branch;resetPlan();location.hash="nuevo";};box.append(btn);}
    el("portfolio-inventory").append(box);
  }
  if(!repos.length)el("portfolio-inventory").textContent="Este alcance todavía no tiene repositorios registrados.";
}
el("view-scope").onchange=()=>overview().catch(error);
el("node-kind").onchange=parents;el("branch-repo").onchange=branchValue;
el("repo").onchange=()=>{resetPlan();el("branch").value=catalogData.production_branches[el("repo").value]||"";};
function saveForm(id,save){
  el(id).onsubmit=async e=>{e.preventDefault();const btn=e.submitter;btn.disabled=true;
    try{await save(new FormData(e.target));await loadCatalog();await loadInventory();await overview();el("catalog-status").textContent="Cambios guardados.";}
    catch(err){el("catalog-status").textContent=err.message;}finally{btn.disabled=false;}};
}
saveForm("node-form",d=>post("/api/catalog",{kind:el("node-kind").value,name:d.get("name"),parent_id:el("node-kind").value==="institution"?null:el("node-parent").value}));
saveForm("collection-form",d=>post("/api/catalog/collections",{name:d.get("name"),component:el("member-component").value,repositories:d.get("repos").split(/\r?\n/).map(x=>x.trim()).filter(Boolean)}));
saveForm("branch-form",()=>post("/api/v3/production-branch",{repo:el("branch-repo").value,branch:el("production").value.trim()}));
async function refresh(){
  runs=(await api("/api/v3/evaluations")).evaluations;
  const selected=new Set([...el("reference").querySelectorAll(":checked")].map(x=>x.value));el("reference").replaceChildren();el("history").replaceChildren();
  for(const e of runs){
    const field=node("label",label(e)),box=document.createElement("input");box.type="checkbox";box.value=e.id;box.checked=selected.has(e.id);field.prepend(box);el("reference").append(field);
    const row=node("article",""),info=node("div",""),badge=node("span",states[e.state]||e.state),actions=node("div","");
    row.className="evaluation-card";badge.className="run-badge";badge.dataset.state=e.state;actions.className="evaluation-actions";
    row.dataset.search=[e.id,e.repository,e.source_name,e.branch,e.product,e.component].filter(Boolean).join(" ").toLocaleLowerCase("es");
    info.append(link(e.repository||e.source_name||e.id,"#live/"+e.id),node("small",[e.product,e.component,e.branch,new Date(e.created).toLocaleString("es-AR")].filter(Boolean).join(" · ")));
    row.append(info,badge,actions);
    if(["succeeded","partial"].includes(e.state)){const html=link("Descargar HTML",report(e.id)+"&download=1");html.download=e.id+".html";actions.append(link("Informe técnico",report(e.id)),html,link("PDF",report(e.id).replace("format=v3","format=pdf")));}
    const active=["running","queued","cancelling"].includes(e.state);
    const details=node("button",active?"Seguir en vivo":"Ver ejecución");
    details.onclick=()=>monitor(e.id,false);
    actions.append(details);
    el("history").append(row);}
  filterHistory();

  await overview();
}
function filterHistory(){
  const query=el("history-query").value.trim().toLocaleLowerCase("es");
  const kind=el("history-kind").value;
  const statesByKind={report:["succeeded","partial"],active:["running","queued","cancelling"],failed:["failed","partial","interrupted","cleanup_failed","timed_out","blocked"]};
  let visible=0;
  for(const card of el("history").children){
    const state=card.querySelector(".run-badge").dataset.state;
    card.hidden=!card.dataset.search.includes(query) || Boolean(kind && !statesByKind[kind].includes(state));
    if(!card.hidden)visible++;
  }
  el("history-count").textContent=!runs.length?"Todavía no hay evaluaciones.":!visible?"Sin coincidencias. Probá otra búsqueda o cambiá el filtro.":visible+" de "+runs.length+" evaluaciones";
}
el("history-query").oninput=filterHistory;
el("history-kind").onchange=filterHistory;
const origins=[...document.querySelectorAll("input[name=origen]")];
const providerValue=()=>origins.find(box=>box.checked)?.value||"";
let canDraft=false,canScan=false,canConfigure=false,settingsReady=false,verifyTls=true;
function setProviders(allowed){
  for(const box of origins){
    box.disabled=box.value!=="archivo" && !allowed.includes(box.value);
    if(box.disabled && box.checked){box.checked=false;changeOrigin();}
  }
  for(const name of ["github","gitlab"])el("allow-"+name).checked=allowed.includes(name);
}
async function loadSettings(){
  settingsReady=false;el("settings-result").textContent="";
  for(const control of el("ajustes").querySelectorAll("form[id$=-settings] input,form[id$=-settings] select,form[id$=-settings] button"))control.disabled=true;
  const [intel,dojo,version,git]=await Promise.all([api("/api/settings/inteligencia"),api("/api/settings/defectdojo"),api("/api/version"),api("/api/v3/git-providers")]);
  el("intel-enabled").checked=intel.enabled;
  el("dojo-url").value=dojo.url||"";el("dojo-type").value=dojo.product_type;el("dojo-mode").value=dojo.mode;
  el("dojo-token").textContent=dojo.token_configurado?"Token de DefectDojo configurado":"Falta configurar el token de DefectDojo";
  verifyTls=Boolean(dojo.verify_tls);
  el("service-status").textContent="Motores habilitados: "+version.engines.join(", ")+" · Base Trivy: "+(version.trivy_snapshot||"sin dato");
  setProviders(git.providers);settingsReady=true;
  for(const control of el("ajustes").querySelectorAll("form[id$=-settings] input,form[id$=-settings] select,form[id$=-settings] button"))control.disabled=false;
}
function showView(){
  if(el("workspace").hidden)return;
  const valid=["programaciones","resumen","historial","hallazgos","aprobaciones","publicaciones","live",...(canScan?["nuevo"]:[]),"ajustes"];
  const hash=location.hash.slice(1).split("/")[0];
  const requested=({evidencia:"live",catalogo:"ajustes",controles:"ajustes",informes:"historial"})[hash]||hash;
  const view=valid.includes(requested)?requested:"resumen";
  for(const section of el("workspace").querySelectorAll(":scope > section"))section.hidden=section.id!==view;
  for(const a of document.querySelectorAll(".nav"))a.setAttribute("aria-current",a.hash==="#"+(["nuevo","live","hallazgos","aprobaciones","publicaciones","programaciones"].includes(view)?"historial":view)?"page":"false");
  if(catalogData)loadArea(view).catch(error);
  if(view==="programaciones" && canScan)loadAgenda().catch(error);
  if(view==="live" && authenticatedRoute!==location.hash){authenticatedRoute=location.hash;loadRunRoute();}
  if(view!=="live")authenticatedRoute="";
  if(view==="hallazgos" && location.hash.includes("/")){el("finding-term").value=decodeURIComponent(location.hash.split("/").slice(1).join("/"));browseFindings();}

  if(view==="ajustes"){
    if(hash==="catalogo"||hash==="controles")selectSettings(hash==="catalogo"?"assets":"controls");
    else filterSettings();
    loadInventory().catch(error);loadControls().catch(error);if(canConfigure)loadSettings().catch(error);}
}
window.addEventListener("hashchange",()=>{
  showView();
  if(catalogData && !el("workspace").hidden && ["#historial","#resumen"].includes(location.hash))refresh().catch(error);
  notifyOnCompletion();
});
function settingsForm(id,save){
  el(id).onsubmit=async event=>{
    event.preventDefault();if(!settingsReady)return;
    const btn=event.submitter;btn.disabled=true;
    try{await save();el("settings-result").textContent="Cambios guardados.";}
    catch(err){el("settings-result").textContent=err.message;}finally{btn.disabled=false;}
  };
}
settingsForm("git-settings",async()=>{
  const providers=["github","gitlab"].filter(name=>el("allow-"+name).checked);
  setProviders((await post("/api/v3/git-providers",{providers})).providers);
});
settingsForm("intel-settings",()=>post("/api/settings/inteligencia",{enabled:el("intel-enabled").checked}));
settingsForm("dojo-settings",()=>post("/api/settings/defectdojo",{url:el("dojo-url").value.trim(),product_type:el("dojo-type").value,mode:el("dojo-mode").value,verify_tls:verifyTls}));
async function start(user){
  el("login").hidden=true;el("workspace").hidden=false;el("logout").hidden=false;el("error").textContent="";
  canDraft=user.permissions.includes("borrador");
  canScan=user.permissions.includes("evaluar");canConfigure=user.permissions.includes("ajustes");
  el("new-history").hidden=el("agenda-nav").hidden=!canScan;el("review-shortcut").hidden=!user.permissions.includes("aprobar");el("settings-nav").hidden=false;
  el("identity").textContent=user.display||user.username;el("global-search").hidden=false;el("sidebar").hidden=false;el("new-cta").hidden=!canScan;
  showView();
  setProviders((await api("/api/v3/git-providers")).providers);
  for(const form of el("ajustes").querySelectorAll("form[id$=-settings],#service-status"))form.closest("form,.tarjeta").hidden=!canConfigure;
  el("catalog-edit").hidden=!user.permissions.includes("catalogo");
  filterSettings();
  await loadCatalog();
  await refresh();showView();

}

el("login").onsubmit=async e=>{e.preventDefault();try{const credentials=Object.fromEntries(new FormData(e.target));if(document.body.dataset.ssh!=="true" && credentials.username==="admin" && credentials.password==="admin"){el("ssh-help").hidden=false;return;}const user=await post("/api/session",credentials);e.target.reset();await start(user);}catch(err){error(err);}};
el("logout").onclick=async()=>{try{await post("/api/session/logout",{});location.reload();}catch(e){error(e);}};
for(const id of ["reference","from-date","to-date"])el(id).onchange=()=>overview().catch(error);
el("copy").onclick=()=>navigator.clipboard.writeText(summary).then(()=>el("copy").textContent="Resumen copiado").catch(error);
function resetPlan(){inspectSequence++;input=null;el("plan").hidden=true;}
function changeOrigin(){
  resetPlan();const provider=providerValue(),archive=provider==="archivo";
  el("source-fields").hidden=!provider;el("project").value="";el("file").value="";
  el("git-label").textContent="URL del repositorio en "+(provider==="github"?"GitHub":"GitLab");
  el("project").placeholder=provider==="github"?"https://github.com/organizacion/repositorio":"https://gitlab.com/grupo/subgrupo/repositorio";
  el("archive-field").hidden=!archive;el("file").required=archive;
  el("git-project").hidden=archive;el("git-token").hidden=archive;el("project").required=Boolean(provider)&&!archive;
  el("token").value="";
};
for(const box of origins)box.onchange=changeOrigin;
for(const id of ["project","branch","token"])el(id).addEventListener("input",resetPlan);
el("file").onchange=()=>{input=null;el("plan").hidden=true;if(el("file").files.length)el("prepare").requestSubmit(el("prepare").querySelector("button"));};
el("prepare").onsubmit=async e=>{e.preventDefault();const seq=++inspectSequence,provider=providerValue(),file=el("file").files[0],button=e.submitter;
  input=null;el("plan").hidden=true;el("error").textContent="";button.disabled=true;
  try{if(provider==="archivo" && file.size>20*1024*1024)throw Error("El máximo es 20 MiB.");
    const d=provider!=="archivo" ? await post("/api/v3/inspect-git",{provider,project:el("project").value,branch:el("branch").value,token:el("token").value}) : await api("/api/v3/inspect",{method:"POST",headers:{"Content-Type":/\.(tgz|tar\.gz)$/i.test(file.name)?"application/gzip":"application/zip","X-OMEGA-CSRF":"1"},body:file});
    if(seq!==inspectSequence)return;
    preparedName=provider==="archivo"?file.name:el("project").value;el("token").value="";
    input=d.input_id;const p=d.profile;
    el("profile").textContent=[preparedName,p.archivos+" archivos",...p.lenguajes,...p.tecnologias,...p.marcos_iac].join(" · ");
    const gaps=d.coverage_gaps||[],panel=el("plan-gaps");
    panel.hidden=!gaps.length;panel.open=false;
    panel.querySelector("summary").textContent="Funciones sin herramienta aplicable · "+gaps.length;
    panel.querySelector("ul").replaceChildren(...gaps.map(([group,tech])=>node("li",group+" · "+tech)));
    const repo=catalogData.nodes.find(n=>n.id===el("repo").value);
    const component=catalogData.nodes.find(n=>n.id===repo?.parent_id);
    const product=catalogData.nodes.find(n=>n.id===component?.parent_id);
    const controls=await api(controlsUrl(product?.id));if(seq!==inspectSequence)return;
    const defaults=new Set(controls.controls.filter(c=>c.default).map(c=>c.id));
    preparedDependencies = d.dependencies || {};
    el("profile").append(node("strong"," · Perfil: "+(product?.name||"General")));
    const controlsById = new Map(controls.controls.map(c => [c.id, c]));
    const groups = new Map();
    el("motors").replaceChildren();for(const scan of d.checks){
      const cap=controlsById.get(scan.id);
      if(!cap)continue;
      if(!groups.has(cap.group)){
        const section=node("fieldset","");section.append(node("legend",cap.group));
        groups.set(cap.group,section);el("motors").append(section);
      }
      const field=node("label",scan.label),box=document.createElement("input");
      box.type="checkbox";box.value=scan.id;box.dataset.motor=scan.motor;box.checked=defaults.has(scan.id);
      field.prepend(box);field.append(node("small",scan.motor+" · "+scan.reason),technologyTags(cap));groups.get(cap.group).append(field);
    }
    el("run").disabled=!d.checks.length;
    preparedRevision=d.commit||"";
    el("plan").hidden=false;updateRequestSummary();
  }catch(err){error(err);}finally{button.disabled=false;}
};
el("run").onclick=async()=>{el("run").disabled=true;try{
  const checks=[...el("motors").querySelectorAll("input:checked")].map(e=>e.value);if(!checks.length)throw Error("Elegí al menos un análisis.");
  const ev=await post("/api/evaluations",preparedRequest());
  el("plan").hidden=true;monitor(ev.id,true);
}catch(err){error(err);}finally{updateRequestSummary();}};
const phases=[["prepare","Preparar fuente"],["scan","Analizar"],["collect","Recoger evidencia"],["cleanup","Liberar recursos"]];
const motorNames={checkov:"Checkov",cdxgen:"cdxgen",trivy:"Trivy · SCA","trivy-fs":"Trivy · archivos",semgrep:"Semgrep"};
function drawWorkflow(e){
  const out=el("progress"),tasks=e.tasks||[],motors=e.motors||[];
  const active=tasks.filter(t=>t.state==="running");
  const openTasks=new Set([...out.querySelectorAll("details[open][data-task-key]")].map(d=>d.dataset.taskKey));
  out.replaceChildren(node("h3",states[e.state]||e.state),node("p",active.length?active.length+" carril(es) en ejecución":"Evaluación "+e.id));
  if(e.requested_by)out.append(node("p","Solicitado por "+e.requested_by));
  const graph=node("div","");graph.className="workflow";
  const independent=node("div",""),dependent=node("div","");
  independent.className=dependent.className="workflow-column";
  independent.append(node("h3","Carriles independientes"));
  dependent.append(node("h3","Después de sus dependencias"));
  graph.append(independent);
  if(motors.some(m=>e.dependencies[m]?.length))graph.append(dependent);
  for(const motor of motors){
    const lane=node("article","");lane.className="workflow-lane";
    const deps=e.dependencies[motor]||[];
    lane.append(node("h3",motorNames[motor]||motor),node("small",deps.length?"Depende de "+deps.map(d=>motorNames[d]||d).join(", "):"Carril independiente"));
    const track=node("ol","");track.className="workflow-track";
    const failed=tasks.some(t=>t.motor===motor && ["failed","timed_out","blocked","cancelled","interrupted"].includes(t.state));
    for(const [key,label] of phases){
      const t=tasks.find(t=>t.motor===motor&&t.stage===key);
      const state=t?.state||((failed||!["queued","running","cancelling"].includes(e.state))?"omitted":"pending");
      const step=node("li","");step.className="step "+state;
      const icon={succeeded:"✓",running:"●",failed:"×",blocked:"!",timed_out:"!",omitted:"–"}[state]||"○";
      step.append(node("b",icon+" "+label),node("small",states[state]||({pending:"En espera",omitted:"Sin ejecutar",interrupted:"Interrumpida",cleanup_failed:"Limpieza fallida"}[state])||state));
      if(t?.duration_s!=null)step.append(node("small",t.duration_s+" s"));
      if(t?.heartbeat && state==="running")step.append(node("small","Señal "+new Date(t.heartbeat).toLocaleTimeString("es-AR")));
      if(t?.detail){const details=node("details","");details.append(node("summary","Detalle"),node("small",t.detail));step.append(details);}
      if(t?.execution_details){
        const card=executionCard("Comando del Job",t.execution_details,t.execution_details.command);
        card.dataset.taskKey=motor+"-"+key;
        card.open=openTasks.has(card.dataset.taskKey);
        step.append(card);
      }else if(t?.finished && key!=="cleanup"){
        step.append(node("small","Sin registro del comando del Job."));
      }
      track.append(step);
    }
    lane.append(track);(deps.length?dependent:independent).append(lane);
  }
  out.append(graph);
}
let watching=0,authenticatedRoute="",preparedRevision="";
let followedRun="",noticeTimer;
async function notifyOnCompletion(){
  clearTimeout(noticeTimer);
  const id=followedRun;
  if(!id || location.hash==="#live/"+id || el("workspace").hidden)return;
  try{
    const run=await api("/api/evaluations/"+encodeURIComponent(id));
    if(id!==followedRun || location.hash==="#live/"+id)return;
    if(["queued","running","cancelling"].includes(run.state)){
      noticeTimer=setTimeout(notifyOnCompletion,6000);return;
    }
    followedRun="";
    const notice=el("run-notice");notice.hidden=false;
    notice.replaceChildren(node("span",(run.source_name||run.id)+" · "+(states[run.state]||run.state)+" "),link("Ver resultado","#live/"+id),action("Cerrar",()=>{notice.hidden=true;}));
    if(["#historial","#resumen"].includes(location.hash))await refresh();
  }catch(err){if(id===followedRun && !el("workspace").hidden)noticeTimer=setTimeout(notifyOnCompletion,12000);}
}
function monitor(id,follow=true){
  if(follow)followedRun=id;
  el("run-notice").hidden=true;
  sessionStorage.setItem("omega-live",id);
  location.hash="live/"+id;
}
function evidenceUrl(f){return "#evidencia/"+encodeURIComponent(f.run)+"/"+encodeURIComponent(f.id);}
function action(text,fn){
  const b=node("button",text);b.type="button";b.onclick=async event=>{b.disabled=true;try{await fn(event);}catch(err){error(err);}finally{b.disabled=false;}};return b;
}
function loadRunRoute(){
  const path=location.hash.split("/"),id=path[1]||sessionStorage.getItem("omega-live");
  if(!id)return;
  const watch=++watching,route=location.hash;
  clearTimeout(timer);
  el("run-actions").replaceChildren();el("run-results").replaceChildren();el("progress").replaceChildren();
  async function poll(){
    try{
      const e=await api("/api/evaluations/"+encodeURIComponent(id));
      if(watch!==watching||route!==location.hash)return;
      const active=["queued","running","cancelling"].includes(e.state);
      el("run-title").textContent=states[e.state]||e.state;
      el("run-context").textContent=label(e)+(e.revision?" · "+e.revision.revision.slice(0,12):"")+" · "+e.id;
      drawWorkflow(e);
      const actions=el("run-actions");
      actions.replaceChildren();
      if(!active){
        if(id===followedRun)followedRun="";
        if(e.artifacts.length){
          actions.append(action("Ver hallazgos",()=>showEvidence(id)),link("Ver informe",report(id)));
        }
        if(canDraft && ["succeeded","partial"].includes(e.state)){
          const editor=node("details"),select=node("select");
          select.setAttribute("aria-label","Tipo de informe");
          for(const [value,title] of [["tecnico","Evaluación técnica"],["ejecutivo","Informe ejecutivo"],["remediacion","Plan de remediación"]]){
            const option=node("option",title);option.value=value;select.append(option);
          }
          editor.append(node("summary","Preparar informe para revisión"),select,action("Crear borrador",async()=>{
            await post("/api/evaluations/"+id+"/reports/"+select.value+"/drafts",{});
            location.hash="aprobaciones";
          }));
          actions.append(editor);
        }
        if(["failed","partial","timed_out","interrupted"].includes(e.state)){
          const failed=e.tasks.filter(t=>["failed","blocked","cleanup_failed","timeout","timed_out"].includes(t.state));
          const msg=node("p","Cobertura pendiente: "+(failed.map(t=>t.motor+" · "+t.stage).join(", ")||e.note||"revisar ejecución"));
          el("run-results").replaceChildren(msg);
        }
        if(canScan){
          const received = new Set(e.artifacts.map(a => a.motor));
          if (["partial","failed","timed_out","interrupted"].includes(e.state) && e.motors.some(m => !received.has(m))) {
            actions.append(action("Reintentar motores sin evidencia",()=>repeatRun(id,"missing")));
          }
          actions.append(action("Repetir la misma revisión",()=>repeatRun(id,"snapshot")));
          if(e.revision)actions.append(action("Evaluar último commit",()=>repeatRun(id,"branch")));
          if(e.checks?.length)actions.append(action("Crear programación",()=>scheduleDialog(e,Boolean(e.revision))));
        }
        if(path[0]==="#evidencia")await showEvidence(id,path[2]);
        return;
      }
      timer=setTimeout(poll,3000);
    }catch(err){if(route===location.hash)error(err);}
  }poll();
}
async function repeatRun(id,policy){const ev=await post("/api/v3/repeat",{id,policy});monitor(ev.id);}
function findingRows(container,d,more){
  for(const f of d.items){
    const article=node("article","");article.className="tarjeta";
    article.append(link(f.rule||f.message,evidenceUrl(f)),node("p",[f.product,f.repository,f.branch,f.engine,f.severity].filter(Boolean).join(" · ")),node("p",f.message||""),node("code",[f.path,f.line].filter(Boolean).join(":")));
    if (f.sources) {
      const evidence = node("details", "");
      evidence.append(node("summary", f.sources.length + " evidencias de motores"));
      for (const source of f.sources) {
        const row = node("p", "");
        row.append(link([source.engine, source.rule, source.severity].filter(Boolean).join(" · "),
          evidenceUrl({run:f.run, id:source.id})));
        evidence.append(row);
      }
      article.append(evidence);
    }
    if(f.remediation)article.append(node("p",f.remediation));
    container.append(article);
  }
  if(more)container.append(more);
}
async function showEvidence(id,fid="",offset=0){
  const route=location.hash,out=el("run-results");
  const d=await api("/api/v3/findings-search?"+new URLSearchParams({run:id,finding:fid,offset,group:"1"}));
  if(location.hash!==route)return;
  if(!offset)out.replaceChildren(node("h2",fid?"Evidencia del hallazgo":"Hallazgos de la evaluación"));
  if(!d.total)out.append(node("p",fid?"Este hallazgo no está disponible.":"Sin hallazgos en los artefactos recibidos."));
  findingRows(out,d,offset+30<d.total?action("Ver más hallazgos",async e=>{e.currentTarget.remove();await showEvidence(id,fid,offset+30);}):null);
  out.scrollIntoView({block:"nearest"});
}
let searchGeneration=0;
async function browseFindings(offset=0){
  const seq=++searchGeneration,out=el("search-findings"),q=el("finding-term").value.trim();
  if(!q)return;
  const d=await api("/api/v3/findings-search?"+new URLSearchParams({q,offset,group:"1"}));
  if(seq!==searchGeneration)return;
  out.replaceChildren(node("h2",d.total+" coincidencias"));
  findingRows(out,d,null);
  if(offset)out.append(action("Anteriores",()=>browseFindings(Math.max(0,offset-30))));
  if(offset+30<d.total)out.append(action("Siguientes",()=>browseFindings(offset+30)));
}
el("all-findings").onsubmit=e=>{e.preventDefault();location.hash="hallazgos/"+encodeURIComponent(el("finding-term").value.trim());browseFindings().catch(error);};
function preparedRequest(){
  const checks=[...el("motors").querySelectorAll(":checked")].map(x=>x.value);
  if(!input||!checks.length)throw Error("Elegí una fuente y al menos un control.");
  return {input_id:input,checks,priority:"normal",source_name:preparedName,branch:el("branch").value.trim(),repository_id:el("repo").value||null};
}
let preparedDependencies = {};
function updateRequestSummary(){
  const selected = [...el("motors").querySelectorAll("input:checked")];
  const byMotor = new Map();
  for (const box of selected) {
    const motor = box.dataset.motor;
    byMotor.set(motor, (byMotor.get(motor) || 0) + 1);
  }
  const context = [preparedName, el("repo").value && el("repo").selectedOptions[0].text,
    el("branch").value, preparedRevision.slice(0,12)].filter(Boolean);
  const summary = el("run-confirm");
  summary.replaceChildren(node("span", context.join(" · ")));
  if (selected.length) {
    const list = node("ul", "");
    for (const [motor, count] of byMotor) {
      list.append(node("li", (motorNames[motor] || motor) + " · " + count +
        (count === 1 ? " control seleccionado" : " controles agrupados en un análisis")));
    }
    const pending = [...byMotor.keys()], all = new Set(pending);
    while (pending.length) {
      for (const dep of preparedDependencies[pending.pop()] || []) {
        if (!all.has(dep)) { all.add(dep); pending.push(dep); }
      }
    }
    for (const motor of all) {
      if (!byMotor.has(motor)) list.append(node("li", (motorNames[motor] || motor) + " · dependencia del análisis"));
    }
    summary.append(list);
  } else {
    summary.append(node("p", "Elegí al menos un control para ejecutar o programar la evaluación."));
  }
  el("run").disabled = el("plan-schedule").disabled = !selected.length;
}
el("motors").onchange=updateRequestSummary;
let scheduleInput=null,scheduleRow=null;
function scheduleDialog(payload,isGit,item=null){
  scheduleInput=payload;scheduleRow=item;
  el("agenda-error").textContent="";
  el("agenda-title").textContent=item?"Reprogramar evaluación":"Programar evaluación";
  el("agenda-source").textContent=payload.source_name+" · "+(payload.branch||"Sin rama declarada")+" · "+payload.checks.length+" controles";
  el("schedule-scope").hidden=!item;
  el("schedule-change").value=item?.state==="done"?"series":"next";
  el("schedule-frequency").value=item?.cadence||"weekly";
  el("schedule-frequency").disabled=!!item && el("schedule-change").value==="next";
  el("schedule-ref").options[1].disabled=!isGit;
  el("schedule-ref").value=payload.source_policy||(isGit?"branch":"snapshot");
  el("schedule-controls").value=payload.control_policy||"current";
  el("schedule-controls").disabled=el("schedule-ref").disabled=!!item;
  const date=item && Date.parse(item.due)>Date.now()?new Date(item.due):new Date(Date.now()+3600000);
  el("schedule-when").value=new Date(date.getTime()-3*3600000).toISOString().slice(0,16);
  el("agenda-dialog").showModal();
}
el("schedule-change").onchange=()=>el("schedule-frequency").disabled=el("schedule-change").value==="next";
el("plan-schedule").onclick=()=>{try{scheduleDialog(preparedRequest(),Boolean(preparedRevision));}catch(err){error(err);}};
el("agenda-close").onclick=()=>el("agenda-dialog").close();
el("agenda-form").onsubmit=async e=>{
  e.preventDefault();const b=e.submitter;b.disabled=true;
  try{
    const obj={...scheduleInput,id:scheduleRow?.id,version:scheduleRow?.version,scope:el("schedule-change").value,
      due:new Date(el("schedule-when").value+":00-03:00").toISOString(),cadence:el("schedule-frequency").value,
      source_policy:el("schedule-ref").value,control_policy:el("schedule-controls").value};
    await post("/api/v3/schedules",obj);el("agenda-dialog").close();location.hash="programaciones";await loadAgenda();
  }catch(err){el("agenda-error").textContent=err.message;}finally{b.disabled=false;}
};
async function loadAgenda(){
  const d=await api("/api/v3/schedules"),out=el("agenda-list");out.replaceChildren();
  if(!d.items.length)out.append(node("p","Todavía no tenés evaluaciones programadas."),link("Nueva evaluación","#nuevo"));
  for(const r of d.items){const box=node("article","");box.className="tarjeta";
    box.append(node("h2",r.payload.source_name),node("p",[{once:"Una vez",weekly:"Semanal",daily:"Diaria"}[r.cadence],new Date(r.due).toLocaleString("es-AR",{timeZone:"America/Argentina/Buenos_Aires"})+" (AR)",{active:"Activa",paused:"Pausada",done:"Finalizada"}[r.state],r.note].filter(Boolean).join(" · ")),
    action("Reprogramar",()=>scheduleDialog(r.payload,r.payload.source_policy==="branch",r)));
    if(r.state==="active")box.append(action("Pausar",async()=>{await post("/api/v3/schedule-pause",{id:r.id,version:r.version});await loadAgenda();}));
    if(r.last_run)box.append(link("Última ejecución","#live/"+r.last_run));out.append(box);
  }
}
const severities=[["critica","Críticas","#ff687c"],["alta","Altas","#ffae59"],["media","Medias","#f1d361"],["baja","Bajas","#56d6ab"]];
const dateLabel=value=>new Date(value).toLocaleDateString("es-AR",{day:"numeric",month:"short",timeZone:"UTC"});
function table(headers,rows){
  const t=node("table",""),head=t.createTHead().insertRow(),body=t.createTBody();
  for(const h of headers)head.append(node("th",h));
  for(const values of rows){const row=body.insertRow();for(const v of values){const td=row.insertCell();td.append(v instanceof Node?v:document.createTextNode(String(v??"—")));}}
  return t;
}
function drawTrend(points){
  const canvas=el("trend-chart"),ctx=canvas.getContext("2d"),w=canvas.width,h=canvas.height;
  ctx.clearRect(0,0,w,h);ctx.font="17px system-ui";const left=40,right=w-43,top=18,bottom=h-34;
  const max=Math.max(1,...points.flatMap(p=>severities.map(([s])=>p.counts[s]||0)));
  const x=i=>points.length===1?(left+right)/2:left+(right-left)*i/(points.length-1),y=v=>bottom-v*(bottom-top)/max;
  for(const v of new Set([0,Math.round(max/2),max])){
    ctx.strokeStyle="#303d53";ctx.beginPath();ctx.moveTo(left,y(v));ctx.lineTo(right,y(v));ctx.stroke();
    ctx.fillStyle="#a4b3ca";ctx.fillText(String(v),2,y(v)+5);
  }
  ctx.textAlign="center";points.forEach((p,i)=>ctx.fillText(dateLabel(p.date),x(i),h-4));ctx.textAlign="left";
  for(const [key,,color] of severities){
    ctx.strokeStyle=color;ctx.fillStyle=color;ctx.lineWidth=3;let prior=null;
    points.forEach((p,i)=>{if(!p.lanes){prior=null;return;}const pt=[x(i),y(p.counts[key]||0)];
      if(prior){ctx.beginPath();ctx.moveTo(...prior);ctx.lineTo(...pt);ctx.stroke();}
      ctx.beginPath();ctx.arc(...pt,4,0,2*Math.PI);ctx.fill();prior=pt;});
  }
  el("trend-key").replaceChildren(...severities.map(([k,name])=>{const s=node("span",name);s.className=k;return s;}));
  if(!points.some(p=>p.lanes))el("trend-key").append(node("p","Sin evidencia en este período."));
  el("trend-data").replaceChildren(table(["Fecha",...severities.map(x=>x[1])],points.map(p=>[dateLabel(p.date),...severities.map(([k])=>p.lanes?p.counts[k]||0:"—")])));
}
function drawCoverage(covered,total){
  const c=el("cover-chart"),ctx=c.getContext("2d");ctx.clearRect(0,0,160,160);ctx.lineWidth=16;
  const arc=(portion,color)=>{ctx.strokeStyle=color;ctx.beginPath();ctx.arc(80,80,63,-Math.PI/2,-Math.PI/2+2*Math.PI*portion);ctx.stroke();};
  arc(1,"#2e3c52");if(total&&covered)arc(covered/total,"#4bd7a8");
  el("coverage-percent").textContent=total?Math.round(100*covered/total)+"%":"—";
  el("cover-label").textContent=total?covered+" con evidencia · "+(total-covered)+" pendientes":"Sin repositorios registrados";
}
function executionCard(title,d,command){
  const card=node("details","");card.className="execution-card";
  card.append(node("summary",title),node("pre",command));
  const fields=[
    ["Usuario del proceso","UID "+d.uid+" · GID "+d.gid],
    ["Cuenta de servicio",d.namespace+"/"+d.service_account+" · token montado: "+(d.service_account_token?"sí":"no")],
    ["Imagen",d.image],
    ["Recursos solicitados",d.resources.requests.cpu+" CPU · "+d.resources.requests.memory+" RAM"],
    ["Límites",d.resources.limits.cpu+" CPU · "+d.resources.limits.memory+" RAM"],
    ["Plazo máximo del Job",d.job_deadline_seconds+" s"],
    ["Volúmenes",d.mounts.map(m=>m.path+" ("+(m.read_only?"lectura":"lectura y escritura")+")").join(" · ")]
  ];
  const dl=node("dl","");
  for(const [key,value] of fields)dl.append(node("dt",key),node("dd",value));
  card.append(dl);return card;
}
function controlCard(c,r){
  const card=executionCard("Comando de "+c.label,r.details,c.command);
  card.dataset.control=c.id;
  const syntax=card.querySelector("pre");
  card.append(node("p","Artefacto: /salida/"+r.output));
  if(r.inner.length){
    card.append(node("strong","Sintaxis interna del lanzador"));
    for(const line of r.inner)card.append(node("pre",line));
  }
  if(r.checks.length>1){
    card.append(node("strong","Comando con los controles marcados"));
    const combined=node("pre","");combined.dataset.combined=c.motor;card.append(combined);
  }
  const actions=node("div","");actions.className="row";card.append(actions);
  const status=node("output","");status.setAttribute("role","status");
  const editor=node("textarea","");editor.rows=3;editor.hidden=true;
  editor.setAttribute("aria-label","Editar comando de "+c.label);
  const help=node("small",c.hint);help.hidden=true;
  card.append(editor,help,status);
  function button(label,action){
    const b=node("button",label);b.type="button";b.onclick=action;actions.append(b);return b;
  }
  function editing(on){
    editor.hidden=help.hidden=save.hidden=cancel.hidden=!on;
    edit.hidden=on;editor.value=c.command;
    if(on)editor.focus();
  }
  const edit=button("Editar comando",()=>editing(true));
  const save=button("Guardar comando",async()=>{
    save.disabled=true;
    try{
      const next=await post("/api/v3/controls/"+c.id+"/command",{command:editor.value,previous:c.command});
      c.command=next.command;syntax.textContent=c.command;editing(false);
      status.textContent="Guardado para las próximas ejecuciones.";
      const updated=await api("/api/v3/controls");previewCommands(updated.recipes);
    }catch(err){status.textContent=err.message;}finally{save.disabled=false;}
  });
  const cancel=button("Cancelar edición",()=>editing(false));
  edit.hidden=!canConfigure;save.hidden=cancel.hidden=true;
  const test=button("Probar comando",async()=>{
    test.disabled=true;status.textContent="Encolando prueba…";
    try{
      const ev=await post("/api/v3/controls/"+c.id+"/test",{command:editor.hidden?c.command:editor.value});
      const view=node("button","Ver ejecución");view.type="button";view.onclick=()=>monitor(ev.id,false);
      const result=node("span","Prueba en cola sobre el repositorio de demostración. ");
      status.replaceChildren(result,view);
      while(card.isConnected){
        const run=await api("/api/evaluations/"+ev.id);
        result.textContent="Prueba "+ev.id+" · "+(states[run.state]||run.state)+
          (run.artifacts?.some(a=>a.motor===c.motor)?" · artefacto recibido":"")+" ";
        if(!["queued","running","cancelling"].includes(run.state))break;
        await new Promise(resolve=>setTimeout(resolve,3000));
      }
    }catch(err){status.textContent=err.message;}finally{test.disabled=false;}
  });
  test.hidden=!canScan;return card;
}
function previewCommands(recipes){
  const list=el("control-list"),selected=new Set([...list.querySelectorAll(":checked")].map(box=>box.value));
  function refreshPreview(){
    for(const output of list.querySelectorAll("[data-combined]")){
      const r=recipes[output.dataset.combined];
      const key=r.checks.filter(id=>selected.has(id)).sort().join(",");
      output.textContent=(r.frameworks && key ? "Checkov · --framework "+key.split(",").map(k=>r.frameworks[k]).sort().join(",") : r.variants[key])||"Motor fuera de la selección.";
    }
  }
  refreshPreview();
  list.onchange=e=>{
    if(e.target.type!=="checkbox")return;
    if(e.target.checked)selected.add(e.target.value);else selected.delete(e.target.value);
    refreshPreview();
  };
}
function controlsUrl(product){
  return "/api/v3/controls"+(product?"?product="+encodeURIComponent(product):"");
}
function technologyTags(control){
  const tags=node("span","");tags.className="technology-tags";
  for(const name of control.technologies)tags.append(node("span",name));
  return tags;
}
let libraryGeneration=0;
async function loadControls(){
  const generation=++libraryGeneration,list=el("control-list");
  el("save-controls").disabled=true;
  const d=await api(controlsUrl(el("control-product").value));
  if(generation!==libraryGeneration)return;
  const entries=d.controls.map(c=>{
    const item=node("article",""),field=node("label",c.label),box=document.createElement("input");
    box.type="checkbox";box.value=c.id;box.checked=c.default;box.disabled=!canConfigure;field.prepend(box);
    item.append(field,node("small",c.group+" · "+c.motor),technologyTags(c),node("p",c.description),
                node("small",c.applicability),controlCard(c,d.recipes[c.motor]));
    return {c,item};
  });
  function render(){
    const key=el("library-view").value,sections=new Map();
    const counts = new Map();
    for (const {c} of entries) counts.set(c[key], (counts.get(c[key]) || 0) + 1);
    list.replaceChildren();
    for(const {c,item} of entries){
      const name=c[key];
      if(!sections.has(name)){
        const section=node("details","");
        section.append(node("summary",name+" · "+counts.get(name)));
        sections.set(name,section);list.append(section);
      }
      sections.get(name).append(item);
    }
    if(d.pending_images?.length)list.append(node("p","Pendientes de imagen offline verificada: "+d.pending_images.join(", ")));
    previewCommands(d.recipes);
    filterSettings();
  }
  el("library-view").onchange=render;render();
  el("save-controls").hidden=!canConfigure;el("save-controls").disabled=false;
}
el("control-product").onchange=()=>{el("control-result").textContent="";loadControls().catch(error);};
el("controls-form").onsubmit=async e=>{
  e.preventDefault();const b=e.submitter;b.disabled=true;
  try{await post("/api/v3/controls",{product:el("control-product").value,defaults:[...el("control-list").querySelectorAll(":checked")].map(x=>x.value)});el("control-result").textContent="Selección guardada para nuevos escaneos.";}
  catch(err){el("control-result").textContent=err.message;}finally{b.disabled=false;}
};
el("coverage-backlog").ontoggle=async()=>{
  if(!el("coverage-backlog").open)return;
  try {
    const {items}=await api("/api/v3/backlog");
    el("backlog-rows").replaceChildren(items.length?table(["Función","Tecnología","Evaluación","Rama","Fecha"],items.map(r=>[r.capability,r.technology,link(r.repository||r.source_name||r.evaluation_id,"#live/"+r.evaluation_id),r.branch||"—",dateLabel(r.created)])):node("p","Sin brechas registradas en las nuevas evaluaciones."));
  } catch(e){error(e);}
};
el("decision-history").ontoggle=async()=>{
  if(!el("decision-history").open)return;
  try {
    const {items}=await api("/api/v3/decisions");
    el("decisions").replaceChildren(items.length?table(["Informe","Estado","Revisor","Fecha","Justificación"],items.map(r=>[link(r.title+" v"+r.version,"/api/reports/"+r.id+"/html?format=v3"),r.state,r.reviewed_by,dateLabel(r.reviewed),r.justification])):node("p","Sin decisiones registradas."));
  } catch(e){error(e);}
};
async function loadArea(view){
  if(!["aprobaciones","publicaciones"].includes(view))return;
  const published=view==="publicaciones";
  const stages=published?["publicado"]:["en_revision","borrador","aprobado"];
  const reports=(await Promise.all(stages.map(state=>api("/api/reports?state="+state)))).flatMap(d=>d.reports);
  const out=el(published?"published-list":"review-list");
  const rows=reports.map(r=>{
    const values=[link(r.title,"/api/reports/"+r.id+"/html?format=v3"),r.version,link(r.evaluation_id,"#live/"+r.evaluation_id)];
    if(!published){
      const status=node("div",({en_revision:"En revisión",borrador:"Borrador",aprobado:"Aprobado"})[r.state]);
      values.push(status);
      if(r.state==="borrador" && canDraft)status.append(action("Enviar a revisión",async()=>{
        await post("/api/reports/"+r.id+"/submit",{});await loadArea(view);
      }));
      if(r.state==="aprobado" && !el("review-shortcut").hidden)status.append(action("Publicar informe",async()=>{
        await post("/api/reports/"+r.id+"/publish",{});location.hash="publicaciones";
      }));
      if(r.state!=="en_revision" || el("review-shortcut").hidden)return values;
      const form=node("details",""),reason=document.createElement("textarea");
      reason.setAttribute("aria-label","Justificación de la decisión");
      form.append(node("summary","Revisar informe"),node("p",r.partial?"Cobertura parcial. Revisá el informe y justificá tu decisión.":"Revisá el informe antes de registrar la decisión."),reason);
      for(const decision of ["aprobar","rechazar"])form.append(action(decision==="aprobar"?"Aprobar":"Rechazar",async()=>{
        await post("/api/reports/"+r.id+"/review",{decision,justification:reason.value});await loadArea(view);
      }));
      status.append(form);
    }
    return values;
  });
  const headings=["Documento","Versión","Evaluación"];
  if(!published)headings.push("Estado y acción");
  out.replaceChildren(rows.length?table(headings,rows):node("p",published?"Todavía no hay informes publicados.":"Sin informes pendientes de revisión."));
}
el("period").onchange=()=>overview().catch(error);
function search(){
  const box=el("results"),q=el("search-input").value.trim().toLocaleLowerCase("es");
  box.replaceChildren();box.hidden=!q;if(!q||!catalogData)return;
  for(const n of catalogData.nodes.filter(n=>n.kind!=="institution" && fullName(n.id).toLowerCase().includes(q)).slice(0,7)){
    const btn=node("button",fullName(n.id));btn.onclick=()=>{if(n.kind==="product"){el("view-scope").value=n.id;location.hash="resumen";overview().catch(error);}
      else if(n.kind==="repository"){el("view-scope").value="selected";for(const box of el("reference").querySelectorAll("input"))box.checked=runs.some(r=>r.id===box.value&&r.repository_id===n.id);location.hash="resumen";overview().catch(error);}
      else{
        el("view-scope").value=n.parent_id;location.hash="catalogo";
        loadInventory().then(()=>{for(const box of el("portfolio-inventory").children)box.open=box.dataset.component===n.id;}).catch(error);
      }closeSearch();};box.append(btn);}
  for(const e of runs.filter(e=>(label(e)+" "+e.id).toLowerCase().includes(q)).slice(0,5)){
    const a=link(label(e),["succeeded","partial"].includes(e.state)?report(e.id):"#live/"+e.id);a.onclick=closeSearch;box.append(a);}
  const findingsLink=link("Buscar «"+q+"» en todos los hallazgos","#hallazgos/"+encodeURIComponent(q));findingsLink.onclick=closeSearch;box.append(findingsLink);
}
function closeSearch(){el("search-input").value="";el("results").hidden=true;}
el("search-input").oninput=search;
document.addEventListener("keydown",e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"&&!el("global-search").hidden){e.preventDefault();el("search-input").focus();}if(e.key==="Escape")closeSearch();});

let settingsArea="controls";
function selectSettings(area){
  settingsArea=area;
  el("setting-query").value="";
  filterSettings();
}
for(const button of el("settings-sections").querySelectorAll("button")){
  button.onclick=()=>selectSettings(button.dataset.area);
}
function filterSettings(){
  const q=el("setting-query").value.trim().toLocaleLowerCase("es");
  const matches=(element)=>element.textContent.toLocaleLowerCase("es").includes(q);
  let count=0;
  for(const button of el("settings-sections").querySelectorAll("button")){
    button.hidden=!canConfigure && ["integrations","service"].includes(button.dataset.area);
    button.setAttribute("aria-pressed",String(!q && settingsArea===button.dataset.area));
  }
  for(const block of el("ajustes").querySelectorAll(":scope > [data-setting]")){
    const visible=!block.hidden && (q?matches(block):block.dataset.setting===settingsArea);
    block.classList.toggle("filter-miss",!visible);
    if(visible){
      count++;
      if(block.tagName==="DETAILS")block.open=true;
    }
  }
  for(const group of el("control-list").querySelectorAll(":scope > details")){
    const groupMatch=matches(group.querySelector("summary"));
    group.classList.toggle("filter-miss",!!q && !matches(group));
    for(const control of group.querySelectorAll(":scope > article")){
      control.classList.toggle("filter-miss",!!q && !groupMatch && !matches(control));
    }
    if(q && matches(group))group.open=true;
  }
  el("setting-count").textContent=q&&!count?"Sin ajustes que coincidan.":"";
}
el("setting-query").oninput=filterSettings;
api("/api/session").then(start).catch(e=>{if(el("login").hidden)error(e);});

