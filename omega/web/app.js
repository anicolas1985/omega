"use strict";
const el=id=>document.getElementById(id);
const node=(tag,value)=>{const e=document.createElement(tag);e.textContent=value;return e;};
const link=(label,url)=>{const a=node("a",label);a.href=url;return a;};
const states={queued:"En cola",running:"En ejecución",succeeded:"Finalizada",partial:"Parcial",failed:"Fallida",cancelled:"Cancelada",blocked:"Bloqueada",interrupted:"Interrumpida",cleanup_failed:"Falló la limpieza",missing:"Sin evidencia",timed_out:"Tiempo agotado",cancelling:"Cancelando"};
const localTime=v=>v?new Date(v).toLocaleString("es-AR",{dateStyle:"short",timeStyle:"short",timeZone:"America/Argentina/Buenos_Aires"}):"";
const label=e=>[e.product,e.component,e.repository||e.source_name||e.id,e.branch,new Date(e.created).toLocaleString("es-AR")].filter(Boolean).join(" · ");
let preparedName="", inspectSequence=0, input=null, runs=[], summary="", timer, generation=0;
function error(e, control=document.activeElement){
  if(control?.matches("button,input,select,textarea,a")){
    let notice=control.nextElementSibling;
    if(!notice?.classList.contains("action-notice")){
      notice=node("output","");notice.className="action-notice";notice.setAttribute("role","alert");
      control.after(notice);
    }
    notice.textContent=e.message;
  }else el("error").textContent=e.message;
}
function httpProblem(status){
  if(status===413)return "El servidor rechazó el archivo por tamaño (HTTP 413). OMEGA acepta hasta 600 MiB; si el archivo pesa menos, el acceso al servidor tiene un límite más bajo y hay que avisar a quien administra OMEGA.";
  if([502,503,504].includes(status))return "OMEGA no respondió a tiempo (HTTP "+status+"). Probá de nuevo en unos minutos.";
  return "El servidor respondió con un error inesperado (HTTP "+status+").";
}
async function api(path,options={}){
  const response=await fetch(path,{cache:"no-store",...options});
  if(!(response.headers.get("Content-Type")||"").includes("application/json"))throw Error(httpProblem(response.status));
  const result=await response.json();
  if(response.status===401){el("workspace").hidden=true;el("login").hidden=false;}
  if(!response.ok)throw Error(result.error||"Falló la consulta");
  return result;
}
const post=(url,body)=>api(url,{method:"POST",headers:{"Content-Type":"application/json","X-OMEGA-CSRF":"1"},body:JSON.stringify(body)});
const report=id=>"/api/evaluations/"+encodeURIComponent(id)+"/reports/tecnico?format=v3";
let catalogData;
let findingsScope = {};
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
  setOptions("view-scope",[["Todas las evaluaciones",""],["Elegir evaluaciones","selected"],...options("product").map(([name,id])=>["Producto · "+name,id]),...groups.map(g=>["Colección · "+g.name,g.id])]);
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
  const filters={scope,ids:selected,production:el("only-production").checked,...dates};
  try{d=await post("/api/v3/dashboard",filters);}
  catch(err){if(seq!==generation)return;el("scope").textContent=err.message;el("metrics").replaceChildren();el("latest-scan").hidden=true;el("priority-panel").hidden=true;el("dash-panels").hidden=true;el("findings").replaceChildren();return;}
  if(seq!==generation)return;
  el("priority-panel").hidden=false;el("dash-panels").hidden=false;
  el("scope").textContent=note+". Última evaluación con evidencia por repositorio y rama.";
  el("findings-scope").textContent=note;
  el("metrics").replaceChildren();el("findings").replaceChildren();
  const stats=[["Repos evaluados",d.repos],["KEV",d.kev],["Hallazgos críticos",d.with_evidence?d.counts.critica||0:"—"],["Hallazgos altos",d.with_evidence?d.counts.alta||0:"—"]];
  summary=[note,...stats.map(([k,v])=>k+" · "+v)].join("\n");
  for(const [k,v] of stats){const box=action(k,()=>{
    findingsScope=filters;
    for(const id of ["severity","priority","repo","product","engine"])el("filter-"+id).value="";
    el("filter-severity").value=({"Hallazgos críticos":"critica","Hallazgos altos":"alta"})[k]||"";
    el("filter-kev").checked=k==="KEV";el("finding-term").value="";
    location.hash="hallazgos";browseFindings().catch(error);
  });box.replaceChildren();box.className="tarjeta compacta";box.append(node("span",k),node("h2",v));el("metrics").append(box);}
  el("copy").disabled=!d.runs;
  drawTrend(d.series);
  el("coverage-percent").textContent=String(d.incomplete);
  el("cover-label").textContent="Combinaciones de repositorio y rama con evidencia parcial o sin evidencia.";
  el("all-alerts").onclick=()=>{findingsScope=filters;el("all-findings").reset();};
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
    if(el("alerts").childElementCount<5){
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
  el("recent").replaceChildren(d.recent.length?table(["Repositorio","Estado","Fecha"],d.recent.map(e=>[link(e.repository||e.source_name,"#live/"+e.id),states[e.state]||e.state,dateLabel(e.created)])):node("p","Sin evaluaciones en el alcance."));
}
async function loadInventory(){
  // Árbol completo del catálogo, con los nodos que todavía no tienen hijos: así se ve lo recién agregado.
  // El catálogo y sus selectores se vuelven a cargar: otra persona u otra pestaña pudo agregar nodos desde el inicio
  // de sesión, y «Analizar este repositorio» necesita que el repositorio nuevo exista en el selector.
  const [d]=await Promise.all([api("/api/v3/overview?days=7"),loadCatalog()]);
  const evidence=Object.fromEntries(d.repositories.map(r=>[r.id,r]));
  const nodes=catalogData?catalogData.nodes:[],root=el("portfolio-inventory");
  const kinds={institution:["Institución","productos"],product:["Producto","componentes"],component:["Componente","repositorios"]};
  const count=(n,plural)=>n+" "+(n===1?plural.slice(0,-1):plural);
  const repoCount=id=>nodes.filter(n=>n.parent_id===id).reduce((sum,n)=>sum+(n.kind==="repository"?1:repoCount(n.id)),0);
  root.replaceChildren();
  const draw=(n,parent)=>{
    const box=node("details","");box.dataset.id=n.id;box.dataset.kind=n.kind;
    if(n.kind==="repository"){
      const r=evidence[n.id],engines=Object.entries(r?r.evidence:{}),branch=(r&&r.branch)||catalogData.production_branches[n.id]||"";
      box.append(node("summary",[n.name,branch||"Sin rama declarada",engines.length+" herramientas con evidencia"].join(" · ")));
      for(const [motor,e] of engines)box.append(link(motor+" · "+e.date,report(e.run)),node("br",""));
      box.append(link("Ver arquitectura","#arquitectura/"+n.id),node("br",""));
      if(canScan){const btn=node("button","Analizar este repositorio");btn.onclick=()=>{keepNewForm=true;el("repo").value=n.id;el("branch").value=branch;resetPlan();location.hash="nuevo";};box.append(btn);}
    }else{
      const [title,childName]=kinds[n.kind],kids=nodes.filter(k=>k.parent_id===n.id),repos=repoCount(n.id);
      box.open=true;
      box.append(node("summary",title+" · "+n.name+" · "+(kids.length?count(kids.length,childName)+(n.kind==="component"?"":" · "+count(repos,"repositorios")):"sin "+childName)));
      if(!kids.length)box.append(node("p","Todavía no tiene "+childName+". Se agregan en «Configurar catálogo y ramas productivas»."));
      for(const k of kids)draw(k,box);
    }
    parent.append(box);
  };
  for(const n of nodes.filter(n=>n.kind==="institution"))draw(n,root);
  if(!root.children.length)root.textContent="El catálogo todavía está vacío.";
}
function openInventoryNode(id){
  const target=el("portfolio-inventory").querySelector('details[data-id="'+CSS.escape(id)+'"]');
  for(let box=target;box;box=box.parentElement&&box.parentElement.closest("details"))box.open=true;
  if(target)target.scrollIntoView({block:"nearest"});
}
el("view-scope").onchange=()=>overview().catch(error);
el("node-kind").onchange=parents;el("branch-repo").onchange=branchValue;
el("repo").onchange=()=>{delete el("repo").dataset.auto;resetPlan();el("branch").value=catalogData.production_branches[el("repo").value]||"";};
function saveForm(id,save){
  el(id).onsubmit=async e=>{e.preventDefault();const btn=e.submitter;btn.disabled=true;
    btn.after(el("catalog-status"));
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
    info.append(link(e.repository||e.source_name||e.id,"#live/"+e.id),node("small",[e.product,e.component,e.branch,localTime(e.created)].filter(Boolean).join(" · ")));
    row.append(info,badge,actions);
    if(["succeeded","partial"].includes(e.state))actions.append(link("Informe técnico",report(e.id)));
    if(["running","queued","cancelling"].includes(e.state)){const live=node("button","Seguir en vivo");live.onclick=()=>monitor(e.id,false);actions.append(live);}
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
    const match=card.dataset.search.includes(query) && !(kind && !statesByKind[kind].includes(state));
    card.hidden=!match || visible>=historyLimit;
    if(match)visible++;
  }
  el("history-more").hidden=visible<=historyLimit;
  el("history-count").textContent=!runs.length?"Todavía no hay evaluaciones.":!visible?"Sin coincidencias. Probá otra búsqueda o cambiá el filtro.":Math.min(visible,historyLimit)+" de "+visible+" evaluaciones"+(visible<runs.length?" · "+runs.length+" en total":"");
}
let historyLimit=20;
el("history-query").oninput=()=>{historyLimit=20;filterHistory();};
el("history-kind").onchange=()=>{historyLimit=20;filterHistory();};
el("history-more").onclick=()=>{historyLimit+=20;filterHistory();};
const origins=[...document.querySelectorAll("input[name=origen]")];
const providerValue=()=>origins.find(box=>box.checked)?.value||"";
let canDraft=false,canScan=false,canConfigure=false,canApprove=false,settingsReady=false,verifyTls=true;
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
  el("dojo-url").value=dojo.url||"";el("dojo-mode").value=dojo.mode;
  el("dojo-token").textContent=dojo.token_configurado?"Token de DefectDojo configurado":"Falta configurar el token de DefectDojo";
  verifyTls=Boolean(dojo.verify_tls);el("dojo-verify").checked=verifyTls;
  el("service-status").textContent="Herramientas habilitadas: "+version.engines.join(", ")+" · Base Trivy: "+(version.trivy_snapshot||"sin dato");
  el("bases-status").textContent=version.engines.includes("trivy")?"Trivy habilitado por digest; la fecha del snapshot figura en el lock de Git.":"Trivy no habilitado todavía. Ejecutá el workflow de bases para publicar el snapshot.";
  setProviders(git.providers);settingsReady=true;
  for(const control of el("ajustes").querySelectorAll("form[id$=-settings] input,form[id$=-settings] select,form[id$=-settings] button"))control.disabled=false;
}
let currentView="",currentHash="",returnView="",returnHash="";
const backLabels={historial:"Evaluaciones",productos:"Productos",ajustes:"Ajustes",hallazgos:"Hallazgos",revision:"Revisión SAE",pipeline:"Pipeline",resumen:"Resumen",programaciones:"Programaciones",excepciones:"Excepciones",nuevo:"Nueva evaluación",live:"Evaluación",arquitectura:"Arquitectura"};
function showView(){
  if(el("workspace").hidden)return;
  const valid=["pipeline","programaciones","excepciones","resumen","historial","hallazgos","revision","productos","arquitectura","live",...(canScan?["nuevo"]:[]),"ajustes"];
  const hash=location.hash.slice(1).split("/")[0];
  const requested=({evidencia:"live",catalogo:"productos",controles:"ajustes",informes:"historial",aprobaciones:"revision",publicaciones:"revision"})[hash]||hash;
  const view=valid.includes(requested)?requested:"resumen";
  if(view==="nuevo" && currentView!=="nuevo"){if(keepNewForm)keepNewForm=false;else clearNewEvaluation();}
  if(view!==currentView){returnView=currentView;returnHash=currentHash;currentView=view;}
  currentHash=location.hash;
  const liveBack=el("live-back");
  liveBack.href=returnView&&returnHash?returnHash:"#historial";
  liveBack.textContent="← "+(returnView&&returnHash?backLabels[returnView]||"OMEGA":"Evaluaciones");
  const productosBack=el("productos-back");
  productosBack.href=returnView==="ajustes"?returnHash:"#ajustes";
  productosBack.hidden=returnView!=="ajustes";
  for(const section of el("workspace").querySelectorAll(":scope > section"))section.hidden=section.id!==view;
  const menu=({nuevo:"historial",live:"historial",arquitectura:"productos"})[view]||view;
  for(const a of document.querySelectorAll(".nav"))a.setAttribute("aria-current",a.hash==="#"+menu?"page":"false");
  if(view==="revision"){selectReviewTab(hash==="publicaciones"||location.hash.endsWith("/publicados")?"publicados":"pendientes");if(catalogData)loadReviews().catch(error);}
  if(view==="productos" && catalogData)loadInventory().catch(error);
  if(view==="arquitectura")openArchitecture().catch(error);
  else archRoute="";
  if(view==="pipeline")openPipeline().catch(pipelineError);
  else closePipeline();
  if(view==="programaciones" && canScan)loadAgenda().catch(error);
  if(view==="excepciones")openExceptions().catch(error);
  if(view==="live" && authenticatedRoute!==location.hash){authenticatedRoute=location.hash;loadRunRoute();}
  if(view!=="live")authenticatedRoute="";
  if(view==="hallazgos"){
    if(location.hash.includes("/")){
      findingsScope={};el("all-findings").reset();
      el("finding-term").value=decodeURIComponent(location.hash.split("/").slice(1).join("/"));
    }
    browseFindings().catch(error);
  }

  if(view==="ajustes"){
    if(hash==="controles")selectSettings("controls");
    else filterSettings();
    loadControls().catch(error);if(canConfigure){loadSettings().catch(error);loadTokens().catch(error);}}
}
function selectReviewTab(name){
  for(const b of el("review-tabs").querySelectorAll("button"))b.setAttribute("aria-selected",String(b.dataset.tab===name));
  for(const p of el("revision").querySelectorAll("[data-review]"))p.hidden=p.dataset.review!==name;
}
for(const b of el("review-tabs").querySelectorAll("button"))b.onclick=()=>{location.hash="revision"+(b.dataset.tab==="publicados"?"/publicados":"");};
window.addEventListener("hashchange",()=>{
  showView();
  if(catalogData && !el("workspace").hidden && ["#historial","#resumen"].includes(location.hash))refresh().catch(error);
  notifyOnCompletion();
});
function settingsForm(id,save){
  el(id).onsubmit=async event=>{
    event.preventDefault();if(!settingsReady)return;
    const btn=event.submitter;btn.disabled=true;
    btn.after(el("settings-result"));
    try{await save();el("settings-result").textContent="Cambios guardados.";}
    catch(err){el("settings-result").textContent=err.message;}finally{btn.disabled=false;}
  };
}
// Tokens de solo escritura: van a Secrets de Kubernetes y la API nunca devuelve el valor.
async function loadTokens(){
  if(!canConfigure)return;
  const [dojo,git]=await Promise.all([api("/api/settings/defectdojo"),api("/api/settings/git-tokens")]);
  el("dojo-token-state").textContent=dojo.token_configurado?"Token configurado.":"Sin token: el envío a DefectDojo queda inactivo.";
  const repos=git.repositorios;
  el("git-token-list").replaceChildren(repos.length?table(["Repositorio programado","Token"],repos.map(r=>[r.repositorio,r.configurado?"Configurado":"Sin token (solo sirve si el repositorio es público)"])):node("p","Todavía no hay programaciones de repositorios Git."));
  el("git-token-repos").replaceChildren(...repos.map(r=>new Option(r.repositorio,r.repositorio)));
}
function tokenForm(id,body){
  el(id).onsubmit=async event=>{
    event.preventDefault();
    const btn=event.submitter,quitar=btn.name==="quitar";
    if(quitar && !confirm("¿Quitar este token? Las tareas que lo usan dejan de funcionar hasta cargar otro."))return;
    btn.disabled=true;btn.closest(".row").after(el("token-result"));
    try{const r=await post(...body(quitar));el("token-result").textContent="Guardado. "+r.aviso;await loadTokens();}
    catch(err){el("token-result").textContent=err.message;}
    finally{btn.disabled=false;for(const input of el(id).querySelectorAll("input[type=password]"))input.value="";}
  };
}
tokenForm("dojo-token-form",quitar=>["/api/settings/defectdojo/token",quitar?{quitar:true}:{token:el("dojo-token-value").value}]);
tokenForm("git-token-form",quitar=>["/api/settings/git-tokens",{repositorio:el("git-token-repo").value.trim(),...(quitar?{quitar:true}:{token:el("git-token-value").value})}]);
settingsForm("git-settings",async()=>{
  const providers=["github","gitlab"].filter(name=>el("allow-"+name).checked);
  setProviders((await post("/api/v3/git-providers",{providers})).providers);
});
settingsForm("intel-settings",()=>post("/api/settings/inteligencia",{enabled:el("intel-enabled").checked}));
settingsForm("dojo-settings",()=>post("/api/settings/defectdojo",{url:el("dojo-url").value.trim(),mode:el("dojo-mode").value,verify_tls:el("dojo-verify").checked}));
async function start(user){
  el("login").hidden=true;el("workspace").hidden=false;el("logout").hidden=false;el("error").textContent="";
  canDraft=user.permissions.includes("borrador");
  canScan=user.permissions.includes("evaluar");canConfigure=user.permissions.includes("ajustes");
  canApprove=user.permissions.includes("aprobar");setArchitecturePermissions(user.permissions);setExceptionPermissions(user);
  el("new-history").hidden=el("agenda-side").hidden=!canScan;el("review-shortcut").hidden=!canApprove;el("settings-nav").hidden=false;
  el("identity").textContent=user.display||user.username;el("global-search").hidden=false;el("sidebar").hidden=false;el("new-cta").hidden=!canScan;
  showView();
  setProviders((await api("/api/v3/git-providers")).providers);
  for(const form of el("ajustes").querySelectorAll("form[id$=-settings],#service-status"))form.closest("form,.tarjeta").hidden=!canConfigure;
  el("catalog-edit").hidden=!user.permissions.includes("catalogo");
  await loadAdministration(user.permissions);
  filterSettings();
  await loadCatalog();
  await refresh();showView();

}

el("login").onsubmit=async e=>{e.preventDefault();try{const credentials=Object.fromEntries(new FormData(e.target));if(document.body.dataset.ssh!=="true" && credentials.username==="admin" && credentials.password==="admin"){el("ssh-help").hidden=false;return;}const user=await post("/api/session",credentials);e.target.reset();await start(user);}catch(err){error(err);}};
el("logout").onclick=async()=>{try{await post("/api/session/logout",{});location.reload();}catch(e){error(e);}};
for(const id of ["reference","from-date","to-date","only-production"])el(id).onchange=()=>overview().catch(error);
el("copy").onclick=()=>navigator.clipboard.writeText(summary).then(()=>el("copy").textContent="Resumen copiado").catch(error);
function wizard(step){
  el("prepare").hidden=step!==1;
  el("plan").hidden=step===1;
  el("technology-step").hidden=step!=="tech";
  el("control-step").hidden=step!==2;
  el("confirmation").hidden=step!==3;
}
el("change-source").onclick=()=>wizard("tech");
el("change-controls").onclick=()=>{wizard(2);el("confirm-step").focus();};
el("confirm-step").onclick=()=>{wizard(3);el("run-priority").focus();};
function resetPlan(){wizard(1);inspectSequence++;input=null;}
let keepNewForm=false;
function clearNewEvaluation(){
  resetPlan();
  el("prepare").reset();
  for(const id of ["project","branch","token","file"])el(id).value="";
  el("repo").value="";delete el("repo").dataset.auto;
  el("plan").hidden=true;el("error").textContent="";
  el("motors").replaceChildren();el("profile").replaceChildren();el("plan-summary").replaceChildren();preparedName="";
  changeOrigin();
}
function changeOrigin(){
  resetPlan();const provider=providerValue(),archive=provider==="archivo";
  if(el("repo").dataset.auto===el("repo").value)el("repo").value="";
  delete el("repo").dataset.auto;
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
  try{if(provider==="archivo" && file.size>600*1024*1024)throw Error("El máximo es 600 MiB.");
    const d=provider!=="archivo" ? await post("/api/v3/inspect-git",{provider,project:el("project").value,branch:el("branch").value,token:el("token").value}) : await api("/api/v3/inspect",{method:"POST",headers:{"Content-Type":/\.(tgz|tar\.gz)$/i.test(file.name)?"application/gzip":"application/zip","X-OMEGA-CSRF":"1"},body:file});
    if(seq!==inspectSequence)return;
    preparedName=provider==="archivo"?file.name:el("project").value;el("token").value="";
    input=d.input_id;const p=d.profile;
    el("confirmation").hidden=true;
    if(provider!=="archivo" && (!el("repo").value || el("repo").dataset.auto===el("repo").value)){
      const name=new URL(preparedName).pathname.split("/").filter(Boolean).pop()?.replace(/\.git$/i,"").toLowerCase();
      const matches=catalogData.nodes.filter(n=>n.kind==="repository"&&n.name.toLowerCase()===name);
      el("repo").value=matches.length===1?matches[0].id:"";
      el("repo").dataset.auto=el("repo").value;
    }
    el("profile").replaceChildren(...[preparedName,p.archivos+" archivos",...p.lenguajes,...p.tecnologias,...p.marcos_iac].map(value=>node("span",value)));
    preparedRevision=d.commit||"";
    const fields=el("technology-fields");fields.replaceChildren();
    for(const [key,title] of [["lenguajes","Lenguajes"],["tecnologias","Manifiestos y tecnologías"],["marcos_iac","Marcos de infraestructura"]]){
      const area=node("fieldset",""),chips=node("div",""),entry=node("select","");
      entry.append(new Option("Elegí una opción",""));
      for(const value of (d.opciones||{})[key]||[])entry.append(new Option(value,value));
      area.append(node("legend",title),chips);chips.className="technology-tags";chips.dataset.field=key;
      const add=value=>{value=value.trim();if(!value||[...chips.children].some(b=>b.dataset.value===value))return;
        const button=action(value+" ×",()=>button.remove());button.dataset.value=value;chips.append(button);};
      for(const value of p[key])add(value);
      area.append(field("Agregar tecnología",entry),action("Agregar",()=>{if(entry.value)add(entry.value);entry.value="";}));fields.append(area);
    }
    el("use-technologies").onclick=async()=>{
      try{
        const changes=Object.fromEntries([...fields.querySelectorAll("[data-field]")].map(chips=>[chips.dataset.field,[...chips.children].map(b=>b.dataset.value)]));
        const updated=await post("/api/v3/revise-technologies",{...changes,input_id:input});
        if(seq!==inspectSequence)return;
        await renderScanChoices(updated,seq);
        wizard(2);updateRequestSummary();
      }catch(err){error(err,el("use-technologies"));}
    };
    fields.append(action("Volver al origen",()=>wizard(1)));
    wizard("tech");
  }catch(err){error(err,button);}finally{button.disabled=false;}
};
const GROUP_HELP={
  "SBOM":"Lista los componentes y dependencias del código. Es un inventario: no encuentra problemas.",
  "CBOM":"Lista la criptografía que usa el código (algoritmos y librerías). También es un inventario.",
  "SCA":"Busca vulnerabilidades conocidas en esas dependencias. Genera hallazgos.",
  "SAST":"Analiza el código fuente en busca de vulnerabilidades. Genera hallazgos.",
  "Secretos":"Busca credenciales y claves en los archivos. Genera hallazgos.",
  "IaC":"Revisa configuraciones de infraestructura como Dockerfile, Kubernetes y Terraform. Genera hallazgos.",
  "Datos sensibles":"Busca datos sensibles en el código, como tarjetas, CBU, registros y tokens. Genera hallazgos."
};
async function renderScanChoices(d,seq){
    const gaps=d.coverage_gaps||[],panel=el("plan-gaps");
    panel.hidden=!gaps.length;panel.open=true;
    panel.querySelector("summary").textContent="Sin herramienta · "+gaps.length;
    panel.querySelector("ul").replaceChildren(...gaps.map(([group,tech])=>node("li",group+" · "+tech+": sin herramienta, queda en el backlog de cobertura")));
    const repo=catalogData.nodes.find(n=>n.id===el("repo").value);
    const component=catalogData.nodes.find(n=>n.id===repo?.parent_id);
    const product=catalogData.nodes.find(n=>n.id===component?.parent_id);
    const controls=await api(controlsUrl(product?.id));if(seq!==inspectSequence)return;
    const defaults=new Set(controls.controls.filter(c=>c.default).map(c=>c.id));
    preparedDependencies = d.dependencies || {};
    el("profile").append(node("strong","Perfil: "+(product?.name||"General")));
    const controlsById = new Map(controls.controls.map(c => [c.id, c]));
    const groups = new Map();
    el("motors").replaceChildren();let shown=0;for(const scan of d.checks){
      const cap=controlsById.get(scan.id);
      if(!cap)continue;
      shown++;
      if(!groups.has(cap.group)){
        const section=node("fieldset","");section.append(node("legend",cap.group));
        if(GROUP_HELP[cap.group]){const help=node("p",GROUP_HELP[cap.group]);help.className="group-help";section.append(help);}
        groups.set(cap.group,section);el("motors").append(section);
      }
      const field=node("label",scan.label),box=document.createElement("input");
      box.type="checkbox";box.value=scan.id;box.dataset.motor=scan.motor;box.checked=defaults.has(scan.id);
      field.prepend(box);field.append(node("small",scan.motor+" · "+scan.reason));
      if(scan.detectado?.length)field.append(node("small","Detectado en este código: "+scan.detectado.join(", ")));
      field.append(node("small",cap.kind==="inventario"?"Resultado: inventario, no genera hallazgos":"Resultado: genera hallazgos"));
      field.append(node("small","Compatible con: "+cap.technologies.join(", ")));
      groups.get(cap.group).append(field);
    }
    el("run").disabled=!d.checks.length;
    variantLibrary=await api("/api/v3/variants");addScanVariants();
    const available=new Set(d.checks.map(c=>c.id));
    const notApplicable=controls.controls.filter(c=>!available.has(c.id));
    el("not-applicable").querySelector("summary").textContent="No aplican a este código · "+notApplicable.length;
    el("not-applicable").querySelector("ul").replaceChildren(...notApplicable.map(c=>node("li",c.label+" · No aplica: requiere "+c.applicability)));
    el("plan-summary").textContent=shown+" controles aplican · "+notApplicable.length+" no aplican · "+gaps.length+" sin herramienta";
}
el("run").onclick=async()=>{const etiqueta=el("run").textContent;el("run").disabled=true;el("run").textContent="Preparando la evaluación…";try{
  const checks=[...el("motors").querySelectorAll("input:checked")].map(e=>e.value);if(!checks.length)throw Error("Elegí al menos un análisis.");
  const ev=await post("/api/v3/launch",preparedRequest());
  wizard(1);monitor(ev.id,true);
}catch(err){error(err,el("run"));}finally{el("run").textContent=etiqueta;updateRequestSummary();}};
const phases=[["prepare","Preparar fuente"],["scan","Analizar"],["collect","Recoger evidencia"],["cleanup","Liberar recursos"]];
const FAILED_TEXT={failed:"falló",timed_out:"superó el tiempo límite",blocked:"bloqueado por la política",cancelled:"cancelado",interrupted:"interrumpido",cleanup_failed:"falló la limpieza"};
const motorNames={checkov:"Checkov",cdxgen:"cdxgen",trivy:"Trivy · SCA","trivy-fs":"Trivy · archivos",semgrep:"Semgrep"};
function drawWorkflow(e){
  const out=el("progress"),tasks=e.tasks||[],motors=e.motors||[];
  const active=tasks.filter(t=>t.state==="running");
  const openTasks=new Set([...out.querySelectorAll("details[open][data-task-key]")].map(d=>d.dataset.taskKey));
  const keep=details=>{details.open=openTasks.has(details.dataset.taskKey);return details;};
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
      if(t?.detail){const details=node("details","");details.dataset.taskKey=motor+"-"+key+"-detalle";details.append(node("summary","Detalle"),node("small",t.detail));step.append(keep(details));}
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
  const b=node("button",text);b.type="button";b.onclick=async event=>{b.disabled=true;try{await fn(event);}catch(err){error(err,b);}finally{b.disabled=false;}};return b;
}
const ACTIVE=["queued","running","cancelling"],FAILED=["failed","timed_out","blocked","cancelled","interrupted","cleanup_failed"];
let runTab="resumen",currentRun="",dojoConfig=null;
function selectRunTab(name){
  runTab=name;
  for(const b of el("run-tabs").querySelectorAll("button"))b.setAttribute("aria-selected",String(b.dataset.tab===name));
  for(const p of el("live").querySelectorAll("[data-panel]"))p.hidden=p.dataset.panel!==name;
}
for(const b of el("run-tabs").querySelectorAll("button"))b.onclick=()=>{
  selectRunTab(b.dataset.tab);
  if(b.dataset.tab==="hallazgos"&&currentRun&&!el("run-results").querySelector("h2"))showEvidence(currentRun).catch(error);
};
function motorRows(e){
  return (e.motors||[]).map(m=>{
    const ts=(e.tasks||[]).filter(t=>t.motor===m),bad=ts.find(t=>FAILED.includes(t.state));
    const state=(e.artifacts||[]).some(a=>a.motor===m)?"succeeded":bad?bad.state:ts.some(t=>t.state==="running")?"running":ACTIVE.includes(e.state)?"queued":"omitted";
    return {motor:m,state,seconds:Math.round(ts.reduce((s,t)=>s+(t.duration_s||0),0)*10)/10,deps:e.dependencies?.[m]||[],
            functions:e.functions?.[m]||[],reason:bad?[etapas[bad.stage]||bad.stage,FAILED_TEXT[bad.state]||bad.state,
            bad.exit_code!=null?"código de salida "+bad.exit_code:"",bad.detail].filter(Boolean).join(" · "):"",log:bad?.execution_details?.log||""};
  });
}
function elapsed(e){
  const end=ACTIVE.includes(e.state)?Date.now():Date.parse(e.updated||e.created);
  const s=Math.max(0,Math.round((end-Date.parse(e.created))/1000));
  return s<60?s+" s":Math.floor(s/60)+" min "+(s%60)+" s";
}
const etapas={prepare:"preparando la fuente",scan:"analizando",collect:"recogiendo evidencia",cleanup:"liberando recursos"};
function estimate(e,rows){
  const hechas=rows.filter(r=>r.state==="succeeded"&&r.seconds>0),restantes=rows.filter(r=>!(r.state==="succeeded"||FAILED.includes(r.state)||r.state==="omitted"));
  if(!ACTIVE.includes(e.state)||!hechas.length||!restantes.length)return "";
  const promedio=hechas.reduce((t,r)=>t+r.seconds,0)/hechas.length,enCurso=Math.max(1,restantes.filter(r=>r.state==="running").length);
  const min=Math.max(1,Math.round(promedio*restantes.length/enCurso/60));
  return "Tiempo restante aprox. "+min+" min";
}
function drawProgress(e,rows){
  const done=rows.filter(r=>r.state==="succeeded"||FAILED.includes(r.state)||r.state==="omitted").length,box=el("run-progress");
  const bar=document.createElement("progress");bar.max=Math.max(rows.length,1);bar.value=done;
  const ahora=(e.tasks||[]).filter(t=>t.state==="running").map(t=>(motorNames[t.motor]||t.motor)+" · "+(etapas[t.stage]||t.stage));
  box.replaceChildren(node("strong",done+" de "+rows.length+" herramientas listas"),bar,node("span",(ACTIVE.includes(e.state)?"En curso hace ":"Duración total ")+elapsed(e)));
  if(ACTIVE.includes(e.state)){
    box.append(node("span",ahora.length?"Ahora: "+ahora.join(" · "):"Esperando un lugar para ejecutar…"));
    const tiempo=estimate(e,rows);if(tiempo)box.append(node("span",tiempo));
  }
  if(ACTIVE.includes(e.state)&&canScan&&e.state!=="cancelling")box.append(action("Cancelar evaluación",async()=>{
    if(!confirm("¿Cancelar la evaluación? Los resultados ya recibidos se conservan."))return;
    await post("/api/evaluations/"+encodeURIComponent(e.id)+"/cancel",{});
  }));
}
function drawSummary(e,rows){
  const out=el("run-summary");
  out.replaceChildren(node("h2","Herramientas"),table(["Herramienta","Función","Estado","Duración","Depende de"],rows.map(r=>{
    const badge=node("span",states[r.state]||({omitted:"Sin ejecutar"})[r.state]||r.state);badge.className="run-badge";badge.dataset.state=r.state;
    return [motorNames[r.motor]||r.motor,r.functions.join(" · ")||"—",badge,r.seconds?r.seconds+" s":"—",r.deps.map(d=>motorNames[d]||d).join(", ")||"—"];
  })));
  for(const r of rows.filter(r=>FAILED.includes(r.state))){
    out.append(node("p","Falló "+(motorNames[r.motor]||r.motor)+(r.functions.length?" ("+r.functions.join(" · ")+")":"")+": "+(r.reason||"sin detalle")+". El registro completo no se guarda; abajo, las últimas líneas si se pudieron leer."));
    if(r.log){const box=node("details","");box.append(node("summary","Últimas líneas del registro de "+(motorNames[r.motor]||r.motor)),node("pre",r.log));out.append(box);}
  }
  const pending=rows.filter(r=>FAILED.includes(r.state)||(e.state==="partial"&&r.state!=="succeeded"));
  const coverage="Cobertura pendiente: "+(pending.map(r=>motorNames[r.motor]||r.motor).join(", ")||e.note||"Evaluación parcial");
  if(pending.length||e.note||e.state==="partial")out.append(node("p",coverage));
  const hallazgos=el("run-results");hallazgos.querySelector("[data-coverage]")?.remove();
  if(pending.length||e.note||e.state==="partial"){const alert=node("p",coverage);alert.dataset.coverage="1";alert.className="aviso";hallazgos.prepend(alert);}
  if(e.requested_by)out.append(node("p","Solicitado por "+e.requested_by+" · "+localTime(e.created)));
}
async function drawRawEvidence(e,out){
  try{
    const ev=await api("/api/evaluations/"+encodeURIComponent(e.id));
    const box=node("div","");box.className="stack";box.append(node("h3","Evidencia cruda de las herramientas"));
    if(!ev.artifacts?.length)box.append(node("p","Sin artefactos de motor recuperados."));
    for(const art of ev.artifacts||[]){
      const a=link(art.motor+" · Artefacto JSON original · SHA-256 "+art.sha256,"/api/evaluations/"+encodeURIComponent(e.id)+"/artifacts/"+art.motor);
      a.download=e.id+"-"+art.motor+".json";a.className="artifact-link";box.append(a);
    }
    out.append(box);
  }catch(err){out.append(node("p",err.message));}
}
function drawPartialReport(e){
  const out=el("run-reports");out.replaceChildren(node("h2","Informe parcial"));
  if(!(e.artifacts||[]).length){out.append(node("p","Todavía no hay resultados. El informe parcial aparece cuando termina la primera herramienta."));return;}
  out.append(node("p","Evaluación en curso: el informe incluye solo las herramientas ya terminadas y se completa al finalizar."),
             link("Ver informe parcial",report(e.id)));
}
async function drawReports(e){
  const out=el("run-reports"),ready=["succeeded","partial"].includes(e.state)||(!ACTIVE.includes(e.state)&&(e.artifacts||[]).length>0);
  out.replaceChildren(node("h2","Informes"));
  if(!ready){out.append(node("p",ACTIVE.includes(e.state)?"Los informes se generan al terminar la evaluación.":"Esta evaluación no tiene evidencia para generar informes."));return;}
  if(!["succeeded","partial"].includes(e.state))out.append(node("p","La evaluación terminó sin completarse: el informe es parcial e incluye solo las herramientas que entregaron evidencia."));
  const links=node("div","");links.className="row";
  links.append(link("Abrir informe técnico",report(e.id)),link("Descargar PDF",report(e.id).replace("format=v3","format=pdf")),link("Contrato para ARGUS","/api/evaluations/"+encodeURIComponent(e.id)+"/runtime-contract"));
  if(e.repository_id)links.append(link("Arquitectura del componente","#arquitectura/"+e.repository_id+"/"+e.id+"/"+e.id));
  out.append(links);
  await drawRawEvidence(e,out);
  if(canDraft){
    const select=node("select","");select.setAttribute("aria-label","Tipo de informe");
    for(const [value,title] of [["tecnico","Evaluación técnica"],["ejecutivo","Informe ejecutivo"],["remediacion","Plan de remediación"]]){const o=node("option",title);o.value=value;select.append(o);}
    const row=node("div","");row.className="row";
    row.append(node("span","Preparar informe para revisión SAE"),select,action("Crear borrador",async()=>{
      await post("/api/evaluations/"+e.id+"/reports/"+select.value+"/drafts",{});location.hash="revision";
    }));
    out.append(row);
  }
  if(!canApprove)return;
  try{
    dojoConfig=dojoConfig||await api("/api/settings/defectdojo");
    if(dojoConfig.mode==="desactivado")return;
    const box=node("div","");box.className="stack";box.append(node("h3","DefectDojo"));out.append(box);
    const {sends,faltantes=[]}=await api("/api/evaluations/"+encodeURIComponent(e.id)+"/defectdojo");
    box.append(sends.length?table(["Fecha","Estado","Detalle"],sends.map(s=>[localTime(s.at||s.created),s.state,s.detail||s.error||"—"])):node("p","Todavía no se envió a DefectDojo."));
    if(faltantes.length)box.append(node("p",(dojoConfig.mode==="automatico"?"El envío automático queda retenido hasta completar: ":"Para enviar a DefectDojo falta completar: ")+faltantes.join("; ")+"."));
    if(dojoConfig.mode==="supervisado" && !faltantes.length)box.append(action("Revisar y enviar a DefectDojo",async()=>{
      const r=await api("/api/evaluations/"+encodeURIComponent(e.id)+"/defectdojo/resumen");
      box.append(table(["Parámetro","Valor que se envía"],[["Destino",r.destino],["Tipo de producto",r.tipo_producto],["Producto",r.producto],["Engagement (repositorio)",r.engagement],["Test",r.test],["Detectado por",r.detectado_por],["Rama",r.rama],["Commit",r.commit],["URL del repositorio",r.url_repositorio],["Versión declarada en el código",r.version],["Evaluación (build)",r.build_id],["Fecha del escaneo",r.fecha_escaneo],["Ambiente",r.ambiente],["Hallazgos a enviar",String(r.hallazgos)],["Severidad mínima",r.severidad_minima],["Cerrar hallazgos anteriores",r.cerrar_anteriores?"Sí":"No"]]));
      box.append(action("Confirmar envío a DefectDojo",async()=>{await post("/api/evaluations/"+encodeURIComponent(e.id)+"/defectdojo",{});dojoConfig=null;await drawReports(e);}));
    }));
  }catch(err){out.append(node("p",err.message));}
}
function drawActions(e,id){
  const actions=el("run-actions");actions.replaceChildren();
  if(ACTIVE.includes(e.state))return;
  if(e.artifacts.length){
    const main=action("Ver hallazgos",async()=>{selectRunTab("hallazgos");await showEvidence(id);});main.classList.add("primary");actions.append(main);
  }
  if(["succeeded","partial"].includes(e.state)){
    const html=link("Descargar informe HTML",report(id)+"&download=1");html.download=id+".html";
    actions.append(link("Ver informe",report(id)),html);
  }
  if(!canScan)return;
  const list=actions;
  const received=new Set(e.artifacts.map(a=>a.motor));
  if(["partial","failed","timed_out","interrupted"].includes(e.state)&&e.motors.some(m=>!received.has(m)))list.append(action("Reintentar motores sin evidencia",()=>repeatRun(id,"missing")));
  list.append(action("Repetir la misma revisión",()=>repeatRun(id,"snapshot")));
  if(e.revision)list.append(action("Evaluar último commit",()=>repeatRun(id,"branch")));
  if(e.checks?.length)list.append(action("Crear programación",()=>scheduleDialog(e,Boolean(e.revision))));
}
function loadRunRoute(){
  const path=location.hash.split("/"),id=path[1]||sessionStorage.getItem("omega-live");
  if(!id)return;
  const watch=++watching,route=location.hash;
  clearTimeout(timer);
  const changed=id!==currentRun;
  if(changed){currentRun=id;for(const k of ["run-actions","run-results","progress","run-summary","run-reports","run-progress"])el(k).replaceChildren();}
  selectRunTab(path[0]==="#evidencia"?"hallazgos":changed?"resumen":runTab);
  let reportsDrawn=false;
  async function poll(){
    try{
      const e=await api("/api/evaluations/"+encodeURIComponent(id));
      if(watch!==watching||route!==location.hash)return;
      const active=ACTIVE.includes(e.state),rows=motorRows(e);
      el("run-title").textContent=states[e.state]||e.state;
      el("run-state").hidden=true;
      el("run-context").textContent=[e.repository||e.source_name||"Evaluación",e.product,e.component,e.branch,e.revision&&"commit "+e.revision.revision.slice(0,12),localTime(e.created)].filter(Boolean).join(" · ");
      drawProgress(e,rows);drawSummary(e,rows);drawWorkflow(e);
      if(!active){
        if(id===followedRun)followedRun="";
        drawActions(e,id);
        if(!reportsDrawn){reportsDrawn=true;await drawReports(e);}
        if(path[0]==="#evidencia")await showEvidence(id,path[2]);
        return;
      }
      drawActions(e,id);drawPartialReport(e);
      timer=setTimeout(poll,3000);
    }catch(err){if(route===location.hash)error(err);}
  }poll();
}
async function repeatRun(id,policy){const ev=await post("/api/v3/repeat",{id,policy});monitor(ev.id);}
function findingRows(container,d,more){
  for(const f of d.items){
    const article=node("article","");article.className="tarjeta";
    article.append(link(f.rule||f.message,evidenceUrl(f)),node("p",[f.product,f.repository,f.branch,f.engine,f.severity].filter(Boolean).join(" · ")),node("p",f.message||""),node("code",[f.path,f.line].filter(Boolean).join(":")));
    article.append(node("small","Control: "+f.control+" · Política de bloqueo sin registrar en esta evaluación"));
    if (f.sources) {
      const evidence = node("details", "");
      evidence.append(node("summary", f.sources.length + " evidencias de motores"));
      for (const source of f.sources) {
        const row = node("p", "");
        row.append(link([source.control||source.engine, source.rule, source.severity].filter(Boolean).join(" · "),
          evidenceUrl({run:f.run, id:source.id})));
        evidence.append(row);
      }
      article.append(evidence);
    }
    if(f.remediation)article.append(node("p",f.remediation));
    const propose=exceptionAction(f);if(propose)article.append(propose);
    container.append(article);
  }
  if(more)container.append(more);
}
async function showEvidence(id,fid="",offset=0){
  const route=location.hash,out=el("run-results");
  const d=await api("/api/v3/findings-search?"+new URLSearchParams({run:id,finding:fid,offset,group:"1"}));
  if(location.hash!==route)return;
  if(!offset){
    const notice=out.querySelector("[data-coverage]");
    out.replaceChildren(node("h2",fid?"Evidencia del hallazgo":"Hallazgos de la evaluación"));
    if(notice)out.prepend(notice);
  }
  if(!d.total)out.append(node("p",fid?"Este hallazgo no está disponible.":"Sin hallazgos en los artefactos recibidos."));
  findingRows(out,d,offset+30<d.total?action("Ver más hallazgos",async e=>{e.currentTarget.remove();await showEvidence(id,fid,offset+30);}):null);
  out.scrollIntoView({block:"nearest"});
}
let searchGeneration=0;
async function browseFindings(offset=0){
  const seq=++searchGeneration,out=el("search-findings"),q=el("finding-term").value.trim();
  const params=new URLSearchParams({q,offset,current:location.hash.startsWith("#hallazgos/")?"0":"1"});
  for(const key of ["scope","from","to"])if(findingsScope[key])params.set(key,findingsScope[key]);
  if(findingsScope.production)params.set("production","1");
  for(const id of findingsScope.ids||[])params.append("ids",id);
  for(const key of ["severity","priority","product","repo","engine"])params.set(key,el("filter-"+key).value.trim());
  if(el("filter-kev").checked)params.set("kev","1");
  const d=await api("/api/v3/findings-search?"+params);
  if(seq!==searchGeneration)return;
  out.replaceChildren(node("h2",d.total+" coincidencias"));
  findingRows(out,d,null);
  if(offset)out.append(action("Anteriores",()=>browseFindings(Math.max(0,offset-30))));
  if(offset+30<d.total)out.append(action("Siguientes",()=>browseFindings(offset+30)));
}
el("all-findings").onsubmit=e=>{e.preventDefault();history.replaceState(null,"","#hallazgos");browseFindings().catch(error);};
function preparedRequest(){
  const selected=[...el("motors").querySelectorAll("input:checked")];
  const checks=[...new Set(selected.map(x=>x.dataset.template||x.value))];
  const selection=Object.fromEntries(selected.map(x=>[x.value,overrideValue(el("motors").querySelector('select[data-variant="'+x.value+'"]'))]));
  if(!input||!checks.length)throw Error("Elegí una fuente y al menos un control.");
  return {input_id:input,checks,selection,profile_id:el("scan-profile").value,priority:el("run-priority").value,source_name:preparedName,branch:el("branch").value.trim(),repository_id:el("repo").value||null,defectdojo:Boolean(el("run-dojo")&&el("run-dojo").checked)};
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
  el("confirm-step").disabled = el("run").disabled = el("plan-schedule").disabled = !selected.length;
}
el("motors").onchange=updateRequestSummary;
let scheduleInput=null,scheduleRow=null;
function scheduleDialog(payload,isGit,item=null){
  scheduleInput=payload;scheduleRow=item;
  el("agenda-error").textContent="";
  el("agenda-title").textContent=item?"Reprogramar evaluación":"Programar evaluación";
  el("agenda-source").textContent=payload.source_name+" · "+(payload.branch||"Sin rama declarada")+" · "+payload.checks.length+" controles";
  el("schedule-scope").hidden=!item;
  el("schedule-priority").value=payload.priority||"normal";
  el("schedule-dojo").checked=Boolean(payload.defectdojo);
  el("schedule-priority").disabled=el("schedule-dojo").disabled=!!item && item.state!=="done";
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
el("schedule-change").onchange=()=>{el("schedule-priority").disabled=el("schedule-dojo").disabled=el("schedule-frequency").disabled=el("schedule-change").value==="next";};
el("plan-schedule").onclick=()=>{try{scheduleDialog(preparedRequest(),Boolean(preparedRevision));}catch(err){error(err);}};
el("agenda-close").onclick=()=>el("agenda-dialog").close();
el("agenda-form").onsubmit=async e=>{
  e.preventDefault();const b=e.submitter;b.disabled=true;
  try{
    const obj={...scheduleInput,id:scheduleRow?.id,version:scheduleRow?.version,scope:el("schedule-change").value,
      priority:el("schedule-priority").value,defectdojo:el("schedule-dojo").checked,due:new Date(el("schedule-when").value+":00-03:00").toISOString(),cadence:el("schedule-frequency").value,
      source_policy:el("schedule-ref").value,control_policy:el("schedule-controls").value};
    await post("/api/v3/schedules",obj);el("agenda-dialog").close();location.hash="programaciones";await loadAgenda();
  }catch(err){el("agenda-error").textContent=err.message;}finally{b.disabled=false;}
};
async function loadAgenda(){
  const d=await api("/api/v3/schedules"),out=el("agenda-list");out.replaceChildren();
  if(!d.items.length)out.append(node("p","Todavía no tenés evaluaciones programadas."),link("Nueva evaluación","#nuevo"));
  for(const r of d.items){const box=node("article","");box.className="tarjeta";
    box.append(node("h2",r.payload.source_name),node("p",[{once:"Una vez",weekly:"Semanal",daily:"Diaria",biweekly:"Cada 14 días",monthly:"Mensual"}[r.cadence],new Date(r.due).toLocaleString("es-AR",{timeZone:"America/Argentina/Buenos_Aires"})+" (AR)",{active:"Activa",paused:"Pausada",done:"Finalizada"}[r.state],r.note].filter(Boolean).join(" · ")),
    action("Reprogramar",()=>scheduleDialog(r.payload,r.payload.source_policy==="branch",r)));
    if(r.state==="active")box.append(action("Pausar",async()=>{await post("/api/v3/schedule-pause",{id:r.id,version:r.version});await loadAgenda();}));
    const change=async verb=>{await post("/api/v3/schedule-"+verb,{id:r.id,version:r.version});await loadAgenda();};
    if(r.state==="paused")box.append(action("Reanudar",()=>{if(confirm("¿Reanudar esta programación?"))return change("resume");}));
    box.append(action("Eliminar",()=>{if(confirm("¿Eliminar esta programación?"))return change("delete");}));
    if(r.last_run)box.append(link("Última ejecución","#live/"+r.last_run));out.append(box);
  }
}
const severities=[["critica","Críticas","#ff687c"],["alta","Altas","#ffae59"],["media","Medias","#f1d361"],["baja","Bajas","#56d6ab"]];
const dateLabel=value=>new Date(value).toLocaleDateString("es-AR",{day:"numeric",month:"short",timeZone:String(value).length<=10?"UTC":"America/Argentina/Buenos_Aires"});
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
  variantLibrary=await api("/api/v3/variants");profileList();
  if(generation!==libraryGeneration)return;
  const entries=d.controls.map(c=>{
    const item=node("article",""),field=node("label",c.label),box=document.createElement("input");
    box.type="checkbox";box.value=c.id;box.checked=c.default;box.disabled=!canConfigure;field.prepend(box);
    item.append(field,node("small",c.group+" · "+c.motor),technologyTags(c),node("p",c.description),
                node("small",c.applicability),controlCard(c,d.recipes[c.motor]),variantButtons(c.id));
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
  try{await post("/api/v3/controls",{product:el("control-product").value,defaults:[...el("control-list").querySelectorAll(":checked")].map(x=>x.value)});el("control-result").textContent="Selección guardada para nuevas evaluaciones.";}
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
async function loadReviews(){await Promise.all([loadArea(false),loadArea(true)]);}
function versionDownloads(r){
  if(!["aprobado","publicado"].includes(r.state))return node("span","—");
  const box=node("div","");box.className="row";
  const pdf=link("PDF","/api/reports/"+r.id+"/pdf");pdf.download=r.id+".pdf";
  const json=link("JSON","/api/reports/"+r.id);json.download=r.id+".json";
  box.append(pdf,json);return box;
}
async function loadArea(published){
  const view=published;
  const stages=published?["publicado"]:["en_revision","borrador","aprobado"];
  const reports=(await Promise.all(stages.map(state=>api("/api/reports?state="+state)))).flatMap(d=>d.reports);
  const out=el(published?"published-list":"review-list");
  const rows=reports.map(r=>{
      const values=[link(r.title,"/api/reports/"+r.id+"/html?format=v3"),r.version,link(r.source_name||r.repository||"Ver evaluación","#live/"+r.evaluation_id),versionDownloads(r)];
    if(!published){
      const status=node("div",({en_revision:"En revisión",borrador:"Borrador",aprobado:"Aprobado"})[r.state]);
      values.push(status);
      if(r.state==="borrador" && canDraft)status.append(action("Enviar a revisión",async()=>{
        await post("/api/reports/"+r.id+"/submit",{});await loadArea(view);
      }));
      if(r.state==="aprobado" && canApprove)status.append(action("Publicar informe",async()=>{
        await post("/api/reports/"+r.id+"/publish",{});location.hash="revision/publicados";
      }));
      if(r.state!=="en_revision" || !canApprove)return values;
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
  const headings=["Documento","Versión","Evaluación","Descargas"];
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
        loadInventory().then(()=>openInventoryNode(n.id)).catch(error);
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
  button.onclick=()=>{if(button.dataset.goto)location.hash=button.dataset.goto;else selectSettings(button.dataset.area);};
}
function settingAllowed(area){
  const block=el("ajustes").querySelector('[data-setting="'+area+'"]');
  if(block?.dataset.perm)return adminPermissions.includes(block.dataset.perm);
  return ["integrations","service"].includes(area)?canConfigure:true;
}
function filterSettings(){
  const q=el("setting-query").value.trim().toLocaleLowerCase("es");
  const matches=(element)=>element.textContent.toLocaleLowerCase("es").includes(q);
  let count=0;
  for(const button of el("settings-sections").querySelectorAll("button")){
    button.hidden=!!button.dataset.area && !settingAllowed(button.dataset.area);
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
// start() usa funciones de los otros scripts diferidos (administración, arquitectura).
// app.js es diferido: corre antes de DOMContentLoaded, que se dispara cuando terminaron todos los scripts diferidos.
const scriptsListos=new Promise(listo=>document.readyState==="complete"?listo():document.addEventListener("DOMContentLoaded",listo,{once:true}));
Promise.all([api("/api/session"),scriptsListos]).then(([user])=>start(user)).catch(e=>{if(el("login").hidden)error(e);});

