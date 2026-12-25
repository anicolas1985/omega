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
  if(!response.ok){const problem=Error(result.error||"Falló la consulta");problem.mfa=!!result.mfa_required;throw problem;}
  return result;
}
const post=(url,body)=>api(url,{method:"POST",headers:{"Content-Type":"application/json","X-OMEGA-CSRF":"1"},body:JSON.stringify(body)});
const report=id=>"/api/evaluations/"+encodeURIComponent(id)+"/reports/tecnico?format=v3";
let catalogData;
let findingsScope = {};
let searchOrigin=null, searchOffset=0;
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
async function loadCatalog(){
  catalogData=await api("/api/catalog");
  const options=kind=>catalogData.nodes.filter(n=>n.kind===kind).map(n=>[fullName(n.id),n.id]);
  setOptions("control-product",[["General",""],...options("product")]);
  setOptions("repo",[["Sin asociar",""],...options("repository")]);
  setOptions("view-scope",[["Todas las evaluaciones",""],["Elegir evaluaciones","selected"]]);
}
function filterDates(){
  const period=el("period").value;
  if(period==="custom")return {from:el("from-date").value,to:el("to-date").value};
  if(period==="all")return {};
  const today=new Date(Date.now()-3*3600000).toISOString().slice(0,10);
  return {to:today,from:new Date(Date.parse(today)-(Number(period)-1)*86400000).toISOString().slice(0,10)};
}
// Lo que el lector entiende primero es el mensaje; la regla queda como dato secundario.
const findingTitle=f=>String(f.message||"").split("\n")[0].slice(0,160)||f.rule||"Hallazgo";
function alertContext(f){
  const observed=f.date?new Date(f.date).toLocaleString("es-AR",{dateStyle:"short",timeStyle:"short",timeZone:"America/Argentina/Buenos_Aires"})+" (AR)":"Sin fecha registrada";
  return ["Producto · "+(f.product||"Sin asignar"),"Rama · "+(f.branch||"Sin registrar"),"Fuente · "+f.source,"Detectado · "+observed];
}
function exploitSignal(f){
  const signals=[];
  if(f.en_kev)signals.push("Explotación conocida · CISA KEV");
  if(f.epss!=null)signals.push("EPSS "+new Intl.NumberFormat("es-AR",{style:"percent",maximumFractionDigits:3}).format(f.epss));
  return signals.join(" · ");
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
  catch(err){if(seq!==generation)return;el("scope").textContent=err.message;el("metrics").replaceChildren();el("priority-panel").hidden=true;el("dash-panels").hidden=true;el("findings").replaceChildren();return;}
  if(seq!==generation)return;
  el("priority-panel").hidden=false;el("dash-panels").hidden=false;
  el("scope").textContent=note+". Última evaluación con evidencia por repositorio y rama.";
  el("findings-scope").textContent=note;
  el("metrics").replaceChildren();el("findings").replaceChildren();
  const verHallazgos=(severity,kev)=>{
    findingsScope=filters;
    for(const id of ["severity","priority","repo","product","engine"])el("filter-"+id).value="";
    el("filter-severity").value=severity;el("filter-kev").checked=kev;el("finding-term").value="";
    location.hash="hallazgos";browseFindings().catch(error);
  };
  const stats=[["Repos evaluados",d.repos,()=>verHallazgos("",false)],["Hallazgos críticos",d.with_evidence?d.counts.critica||0:"—",()=>verHallazgos("critica",false)],["Hallazgos altos",d.with_evidence?d.counts.alta||0:"—",()=>verHallazgos("alta",false)],["Explotación conocida (KEV)",d.kev,()=>verHallazgos("",true)]];
  summary=[note,...stats.map(([k,v])=>k+" · "+v)].join("\n");
  for(const [k,v,fn] of stats){const box=action(k,fn);box.replaceChildren();box.className="tarjeta compacta";box.append(node("span",k),node("h2",v));el("metrics").append(box);}
  el("copy").disabled=!d.runs;
  // Con menos de dos fechas con evidencia no hay tendencia que mostrar.
  document.querySelector(".trend").hidden=(d.series||[]).filter(p=>p.lanes).length<2;
  drawTrend(d.series);
  drawRemediacion(d.remediacion);
  drawTodo(d,verHallazgos);
  el("all-alerts").onclick=()=>{findingsScope=filters;el("all-findings").reset();};
  const profile=el("risk-profile");
  profile.replaceChildren(node("h3","Por severidad"));
  const total=severities.reduce((sum,[key])=>sum+(d.counts[key]||0),0);
  for(const [key,name] of severities){
    // Barra propia: un <meter> vacío se dibuja lleno en algunos navegadores.
    const count=d.counts[key]||0, line=node("div",""), bar=node("span",""), fill=node("i","");
    line.className="risk-band "+key;bar.className="risk-bar";bar.setAttribute("role","img");
    bar.setAttribute("aria-label",name+": "+(d.with_evidence?count+" de "+total:"sin evidencia"));
    fill.style.width=(total?Math.round(count*100/total):0)+"%";bar.append(fill);
    line.append(node("span",name),node("strong",d.with_evidence?count:"—"),bar);profile.append(line);
  }
  el("alerts").replaceChildren();
  for(const f of d.top){const title=f.priority+" · "+findingTitle(f),detail=node("details","");
    detail.append(node("summary",title),...(exploitSignal(f)?[node("p",exploitSignal(f))]:[]),node("p",alertContext(f).join("  |  ")),node("p",[f.source,f.path,f.line].filter(Boolean).join(" · ")),node("p",f.message),node("p",f.remediation||"Sin remediación informada por la herramienta."),link("Ver evidencia",evidenceUrl(f)));
    el("findings").append(detail);
    if(el("alerts").childElementCount<5){
      const row=node("div",""),signal=node("strong",exploitSignal(f));
      row.className="priority-alert";row.dataset.severity=f.severity;
      signal.className=f.en_kev?"signal kev":f.epss!=null?"signal epss":"signal";
      const meta=node("div","");meta.className="alert-meta";
      meta.append(...alertContext(f).map(value=>node("span",value)),node("span","Regla · "+f.rule));
      row.append(node("b",f.priority),link(findingTitle(f),evidenceUrl(f)),...(signal.textContent?[signal]:[]),meta);
      el("alerts").append(row);
      summary+="\n"+[title,signal.textContent,...alertContext(f)].filter(Boolean).join(" | ");
    }
  }
  if(!d.top.length){const msg=d.with_evidence?"Sin hallazgos en la evidencia del alcance.":d.runs?"Las evaluaciones seleccionadas todavía no tienen evidencia finalizada.":"No hay evaluaciones para esta selección.";
    el("alerts").textContent=el("findings").textContent=msg;}
  el("recent").replaceChildren(d.recent.length?table(["Repositorio","Estado","Fecha"],d.recent.map(e=>[link(e.repository||e.source_name,"#live/"+e.id),states[e.state]||e.state,dateLabel(e.created)])):node("p","Sin evaluaciones en el alcance."));
}
function drawTodo(d,verHallazgos){
  // En curso y con fallas miran todas las evaluaciones; los hallazgos siguen el filtro de abajo.
  const ultimas=new Map();
  for(const e of runs){const key=(e.repository||e.source_name||e.id)+"\u0000"+(e.branch||"");if(!ultimas.has(key))ultimas.set(key,e);}
  const enCurso=runs.filter(e=>ACTIVE.includes(e.state)).length;
  const conFallas=[...ultimas.values()].filter(e=>FAILED.includes(e.state)).length;
  const historial=kind=>()=>{el("history-query").value="";el("history-kind").value=kind;historyLimit=20;filterHistory();location.hash="historial";};
  const criticas=d.with_evidence?d.counts.critica||0:0,altas=d.with_evidence?d.counts.alta||0:0;
  const items=[
    [conFallas,conFallas===1?"evaluación fallida (la última de su repositorio y rama)":"evaluaciones fallidas (la última de su repositorio y rama)","Ver y reintentar",historial("failed")],
    [criticas,criticas===1?"hallazgo crítico":"hallazgos críticos","Revisar",()=>verHallazgos("critica",false)],
    [d.kev,d.kev===1?"hallazgo con explotación conocida (KEV)":"hallazgos con explotación conocida (KEV)","Revisar",()=>verHallazgos("",true)],
    [altas,altas===1?"hallazgo alto":"hallazgos altos","Revisar",()=>verHallazgos("alta",false)],
    [d.incomplete,d.incomplete===1?"repositorio y rama sin evidencia completa: alguna herramienta no terminó":"repositorios y ramas sin evidencia completa: alguna herramienta no terminó","Ver evaluaciones",historial("failed")],
    [enCurso,enCurso===1?"evaluación en curso":"evaluaciones en curso","Seguir",historial("active")],
  ].filter(([n])=>n>0);
  const list=el("todo");list.replaceChildren();
  for(const [n,texto,boton,fn] of items){const li=node("li","");li.append(node("strong",String(n)),node("span",texto),action(boton,fn));list.append(li);}
  if(!items.length)list.append(node("li",runs.length?"Nada pendiente: no hay evaluaciones fallidas ni en curso, ni hallazgos críticos o altos en el alcance elegido.":"Todavía no hay evaluaciones. Empezá con «Nueva evaluación»."));
}
el("view-scope").onchange=()=>overview().catch(error);
el("repo").onchange=()=>{delete el("repo").dataset.auto;resetPlan();el("branch").value=catalogData.production_branches[el("repo").value]||"";};
async function refresh(){
  runs=(await api("/api/v3/evaluations")).evaluations;
  const selected=new Set([...el("reference").querySelectorAll(":checked")].map(x=>x.value));el("reference").replaceChildren();el("history").replaceChildren();
  for(const e of runs){
    const field=node("label",label(e)),box=document.createElement("input");box.type="checkbox";box.value=e.id;box.checked=selected.has(e.id);field.prepend(box);el("reference").append(field);
    const row=node("article",""),info=node("div",""),badge=node("span",states[e.state]||e.state),actions=node("div","");
    row.className="evaluation-card";badge.className="run-badge";badge.dataset.state=e.state;actions.className="evaluation-actions";
    row.dataset.search=[e.id,e.repository,e.source_name,e.branch,e.product,e.component].filter(Boolean).join(" ").toLocaleLowerCase("es");
    const titulo=link(e.repository||e.source_name||e.id,"#live/"+e.id);titulo.title="Identificador: "+e.id;
    info.append(titulo,node("small",[e.product,e.component,e.branch?"Rama "+e.branch:"",localTime(e.created)].filter(Boolean).join(" · ")),
      node("small",[origenLabel(e.source_type),e.secret_alias==="anónimo"?"Anónimo (sin credencial)":e.secret_alias?"Con credencial de la bóveda ("+e.secret_alias+")":""].filter(Boolean).join(" · ")));
    row.append(info,badge,actions);
    actions.append(action("Copiar id",async()=>{await navigator.clipboard.writeText(e.id);avisar("Identificador copiado.");}));
    if(["succeeded","partial"].includes(e.state)){
      actions.append(link("Informe técnico",report(e.id)));
      const gate=action("OPA Gate",async()=>{
        const g=await api("/api/evaluations/"+encodeURIComponent(e.id)+"/opa");
        gate.textContent="OPA Gate: "+["pasa","error técnico","violación"][g.exit_code]+" ("+g.exit_code+")";
        gate.title=g.deny.join("\n");gate.dataset.gate=g.exit_code;
      });
      actions.append(gate);
    }
    if(["running","queued","cancelling"].includes(e.state)){const live=node("button","Seguir en vivo");live.onclick=()=>monitor(e.id,false);actions.append(live);}
    if(canConfigure&&["succeeded","partial","failed","cancelled","blocked","timed_out"].includes(e.state)){
      const borrar=action("Eliminar",async()=>{
        if(!await confirmar("¿Eliminar la evaluación de "+(e.repository||e.source_name||e.id)+(e.branch?" · "+e.branch:"")+" y sus resultados? Esta acción es definitiva.","Eliminar evaluación",true))return;
        const result=await post("/api/evaluations/"+encodeURIComponent(e.id)+"/delete",{confirm:true});
        if(sessionStorage.getItem("omega-live")===e.id)sessionStorage.removeItem("omega-live");
        await refresh();
        if(result.cleanup_pending)avisar("La evaluación se eliminó. Los archivos pendientes se limpiarán automáticamente.");
      });
      borrar.className="quiet-danger";borrar.setAttribute("aria-label","Eliminar evaluación de "+(e.repository||e.source_name||e.id));actions.append(borrar);
    }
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
// Orígenes de la spec v1 (§2A). Los de archivo no usan la bóveda; los git* exigen un alias.
const esArchivo=p=>p==="archivo"||p==="openapi-spec";
const GIT_ORIGENES=["github","gitlab","bitbucket","azure-devops-git","git"];
let gitHosts={github:"github.com"};
const origenGit=p=>({github:["GitHub","https://github.com/organizacion/repositorio"],
  gitlab:["GitLab","https://"+(gitHosts.gitlab||"gitlab.com")+"/grupo/subgrupo/repositorio"],
  bitbucket:["Bitbucket","https://bitbucket.org/espacio/repositorio"],
  "azure-devops-git":["Azure DevOps","https://dev.azure.com/organizacion/proyecto/_git/repositorio"],
  git:["el servidor Git","https://"+(gitHosts.git||"git.empresa.example")+"/grupo/repositorio"]})[p]||["Git",""];
const ORIGENES={zip:"ZIP",tar:"tar.gz",archivo:"Archivo",github:"GitHub",gitlab:"GitLab",bitbucket:"Bitbucket","azure-devops-git":"Azure DevOps",git:"Servidor Git","openapi-spec":"Especificación OpenAPI"};
const origenLabel=t=>"Origen: "+(ORIGENES[t]||t);
let canScan=false,canConfigure=false,canApprove=false,canDraft=false,settingsReady=false;
function setProviders({providers:allowed,hosts}){
  if(hosts){
    gitHosts=hosts;
    el("gitlab-host").textContent=hosts.gitlab;
    el("git-host").textContent=hosts.git||"sin configurar (OMEGA_GIT_HOST)";
    el("allow-git").disabled=!hosts.git;
  }
  for(const box of origins){
    box.disabled=!esArchivo(box.value) && !allowed.includes(box.value);
    if(box.disabled && box.checked){box.checked=false;changeOrigin();}
  }
  for(const name of GIT_ORIGENES)el("allow-"+name).checked=allowed.includes(name);
}
async function loadSettings(){
  settingsReady=false;el("settings-result").textContent="";
  for(const control of el("ajustes").querySelectorAll("form[id$=-settings] input,form[id$=-settings] select,form[id$=-settings] button"))control.disabled=true;
  const [intel,dojo,version,git,storage,alerts]=await Promise.all([api("/api/settings/inteligencia"),api("/api/settings/defectdojo"),api("/api/version"),api("/api/v3/git-providers"),api("/api/settings/almacenamiento"),api("/api/settings/avisos")]);
  pintarAvisosAjustes(alerts);
  el("intel-enabled").checked=intel.enabled;
  el("dojo-url").value=dojo.url||"";el("dojo-product-type").value=dojo.product_type||"";el("dojo-mode").value=dojo.mode;
  el("dojo-token").textContent=dojo.token_configurado?"Token de DefectDojo configurado":"Falta configurar el token de DefectDojo";
  el("service-status").textContent="Herramientas habilitadas: "+version.engines.join(", ")+" · Fecha de imagen Trivy: "+(version.trivy_snapshot||"sin dato")+" · Versión "+(version.release||"sin dato");
  pintarAlmacenamiento(storage);
  pintarBases();
  setProviders(git);settingsReady=true;
  for(const control of el("ajustes").querySelectorAll("form[id$=-settings] input,form[id$=-settings] select,form[id$=-settings] button"))control.disabled=false;
}
function pintarLote(lote){
  const minutos=lote?.edad_minutos;
  if(lote && Number.isInteger(minutos) && minutos>=0 && Number.isFinite(Date.parse(lote.fecha))){
    const dias=Math.floor(minutos/1440);
    const edad=dias ? dias+(dias===1?" día":" días") : minutos>=60 ? Math.floor(minutos/60)+" h" : minutos ? minutos+" min" : "menos de un minuto";
    const fecha=new Date(lote.fecha).toLocaleString("es-AR",{dateStyle:"short",timeStyle:"short",timeZone:"America/Argentina/Buenos_Aires"});
    el("bases-status").textContent="Trivy, Grype y OSV · Lote generado hace "+edad+" · "+fecha+" (AR).";
  }else{
    el("bases-status").textContent="Trivy, Grype y OSV · Sin fecha de lote confirmada. Actualizá una base para generar un lote nuevo.";
  }
}
const BASES={trivy:"Trivy",grype:"Grype",osv:"OSV"};let basesTimer=0;
const ESTADO_BASE={en_cola:"En cola…",en_curso:"Actualizando…",fallida:"Falló",lista:"Lista"};
async function pintarBases(){
  clearTimeout(basesTimer);
  let b;try{b=await api("/api/settings/bases")}catch(e){el("bases-motores").replaceChildren();return}
  pintarLote(b.lote_offline);
  el("bases-motores").replaceChildren(...Object.entries(BASES).map(([m,nombre])=>{
    const info=b.motores[m],u=info.ultimo,tr=document.createElement("tr");
    const ultima=info.actualizada?localTime(info.actualizada):"Sin actualizaciones desde OMEGA";
    const estado=u&&u.estado!=="lista"?ESTADO_BASE[u.estado]+(u.estado==="fallida"&&u.nota?" · "+u.nota:""):"";
    const boton=document.createElement("button");boton.type="button";boton.textContent="Actualizar "+nombre;
    boton.disabled=b.en_curso||b.ejecutor!=="kubernetes";
    boton.onclick=async()=>{boton.disabled=true;try{await post("/api/settings/bases/actualizar",{motor:m});el("bases-result").textContent="Actualización de "+nombre+" pedida.";}catch(e){el("bases-result").textContent=e.message}pintarBases()};
    const c=[document.createElement("th"),document.createElement("td"),document.createElement("td")];
    c[0].scope="row";c[0].textContent=nombre;c[1].textContent=ultima+(estado?" · "+estado:"");c[2].append(boton);
    tr.append(...c);return tr;
  }));
  if(b.en_curso)basesTimer=setTimeout(pintarBases,5000);
  else if(el("bases-result").textContent.endsWith("pedida."))el("bases-result").textContent="";
}
let currentView="",currentHash="",returnView="",returnHash="";
const backLabels={aprobaciones:"Aprobaciones",dast:"Validaciones DAST",historial:"Evaluaciones",ajustes:"Ajustes",hallazgos:"Hallazgos",pipeline:"Pipeline",resumen:"Inicio",programaciones:"Programaciones",nuevo:"Nueva evaluación",live:"Evaluación",arquitectura:"Arquitectura",novedades:"Novedades"};
function showView(){
  if(el("workspace").hidden)return;
  const valid=["novedades","aprobaciones","dast","pipeline","programaciones","resumen","historial","hallazgos","arquitectura","live",...(canScan?["nuevo"]:[]),"ajustes"];
  const hash=location.hash.slice(1).split("/")[0];
  const requested=({evidencia:"live",catalogo:"historial",productos:"historial",controles:"ajustes",informes:"historial",publicaciones:"aprobaciones",revision:"aprobaciones"})[hash]||hash;
  const view=valid.includes(requested)?requested:"resumen";
  const notFound="No encontramos la página «";
  if(hash&&view!==requested)el("error").textContent=notFound+hash+"». Te mostramos el Inicio.";
  else if(el("error").textContent.startsWith(notFound))el("error").textContent="";
  if(view==="nuevo" && currentView!=="nuevo")clearNewEvaluation();
  if(view==="nuevo")wizardSummary();
  if(view!==currentView){returnView=currentView;returnHash=currentHash;currentView=view;}
  currentHash=location.hash;
  const liveBack=el("live-back");
  liveBack.href=returnView&&returnHash?returnHash:"#historial";
  liveBack.textContent="← "+(returnView&&returnHash?backLabels[returnView]||"OMEGA":"Evaluaciones");
  for(const section of el("workspace").querySelectorAll(":scope > section"))section.hidden=section.id!==view;
  const modo=canConfigure&&["ajustes","dast"].includes(view)?"admin":"uso";
  document.body.dataset.modo=modo;
  for(const b of document.querySelectorAll(".modo button"))b.setAttribute("aria-pressed",String(b.dataset.modo===modo));
  const menu=({nuevo:"historial",live:"historial",arquitectura:"historial"})[view]||view;
  for(const a of document.querySelectorAll(".nav"))a.setAttribute("aria-current",a.hash==="#"+menu?"page":"false");
  if(view==="novedades")loadNovedades().catch(error);
  if(view==="aprobaciones")loadApprovals().catch(error);
  if(view==="arquitectura")openArchitecture().catch(error);
  else archRoute="";
  if(view==="dast")openDast().catch(err=>{el("dast-message").textContent=err.message;});
  if(view==="pipeline")openPipeline().catch(pipelineError);
  else closePipeline();
  if(view==="programaciones" && canScan)loadAgenda().catch(error);
  if(view==="live" && authenticatedRoute!==location.hash){authenticatedRoute=location.hash;loadRunRoute();}
  if(view!=="live")authenticatedRoute="";
  if(view==="hallazgos"){
    const origin=returnView==="live" && searchOrigin?.route===location.hash ? searchOrigin : null;
    searchOrigin=null;
    if(!origin && location.hash.includes("/")){
      findingsScope={};el("all-findings").reset();
      el("finding-term").value=decodeURIComponent(location.hash.split("/").slice(1).join("/"));
    }
    browseFindings(origin?.offset||0,origin?.href).catch(error);
  }

  if(view==="ajustes"){
    if(hash==="controles")selectSettings("controls");
    else filterSettings();
    loadControls().catch(error);if(canConfigure){loadSettings().catch(error);loadTokens().catch(error);}}
}
window.addEventListener("hashchange",()=>{
  showView();anunciarVista(true);
  if(catalogData && !el("workspace").hidden && ["#historial","#resumen"].includes(location.hash))refresh().catch(error);
  notifyOnCompletion();
});
function tamano(bytes){return bytes>=1073741824?(bytes/1073741824).toFixed(1)+" GB":(bytes/1048576).toFixed(1)+" MB";}
function pintarAlmacenamiento(r){
  el("storage-days").value=r.dias_retencion;
  el("storage-state").textContent=r.archivos+" fuentes ocupan "+tamano(r.bytes)+". Vencidas: "+r.vencidas_archivos+" ("+tamano(r.vencidas_bytes)+"). En uso por evaluaciones o programaciones: "+r.en_uso+".";
}
settingsForm("storage-settings",()=>post("/api/settings/almacenamiento",{dias:Number(el("storage-days").value)}).then(async r=>pintarAlmacenamiento(r)));
el("storage-simulate").onclick=async()=>{
  el("storage-result").textContent="Calculando…";
  try{const r=await post("/api/settings/almacenamiento/limpiar",{ejecutar:false});
    el("storage-result").textContent="Simulación: se liberarían "+r.reporte.vencidas_archivos+" fuentes ("+tamano(r.reporte.vencidas_bytes)+"). Nada se borró.";}
  catch(err){el("storage-result").textContent=err.message;}
};
el("storage-clean").onclick=async()=>{
  const r0=await api("/api/settings/almacenamiento");
  if(!r0.vencidas_archivos){el("storage-result").textContent="No hay fuentes vencidas para liberar.";return;}
  if(!await confirmar("¿Liberar "+r0.vencidas_archivos+" fuentes vencidas ("+tamano(r0.vencidas_bytes)+")? Los resultados y los informes se conservan.","Liberar fuentes",true))return;
  try{const r=await post("/api/settings/almacenamiento/limpiar",{ejecutar:true});
    el("storage-result").textContent="Se liberaron "+r.borrados+" fuentes.";pintarAlmacenamiento(r.reporte);}
  catch(err){el("storage-result").textContent=err.message;}
};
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
  const dojo=await api("/api/settings/defectdojo");
  el("dojo-token-state").textContent=dojo.token_configurado?"Token configurado.":"Sin token: el envío a DefectDojo queda inactivo.";
}
function tokenForm(id,body){
  el(id).onsubmit=async event=>{
    event.preventDefault();
    const btn=event.submitter,quitar=btn.name==="quitar";
    if(quitar && !await confirmar("¿Quitar este token? Las tareas que lo usan dejan de funcionar hasta cargar otro.","Quitar token",true))return;
    btn.disabled=true;btn.closest(".row").after(el("token-result"));
    try{const r=await post(...body(quitar));el("token-result").textContent="Guardado. "+r.aviso;await loadTokens();}
    catch(err){el("token-result").textContent=err.message;}
    finally{btn.disabled=false;for(const input of el(id).querySelectorAll("input[type=password]"))input.value="";}
  };
}
tokenForm("dojo-token-form",quitar=>["/api/settings/defectdojo/token",quitar?{quitar:true}:{token:el("dojo-token-value").value}]);
settingsForm("git-settings",async()=>{
  const providers=GIT_ORIGENES.filter(name=>el("allow-"+name).checked&&!el("allow-"+name).disabled);
  setProviders(await post("/api/v3/git-providers",{providers}));
});
settingsForm("intel-settings",()=>post("/api/settings/inteligencia",{enabled:el("intel-enabled").checked}));
function pintarAvisosAjustes(a){
  el("avisos-webhook").value="";
  el("avisos-estado").textContent=a.webhook_configurado?"Webhook configurado: "+a.webhook_host+(a.updated_by?" · lo cargó "+a.updated_by:""):"Sin webhook: los avisos se ven solo en OMEGA.";
}
settingsForm("avisos-settings",async()=>{
  const url=el("avisos-webhook").value.trim();
  if(!url)throw new Error("Pegá la URL del webhook, o usá «Quitar webhook».");
  pintarAvisosAjustes(await post("/api/settings/avisos",{webhook:url}));
});
el("avisos-quitar").onclick=async()=>{try{pintarAvisosAjustes(await post("/api/settings/avisos",{webhook:""}));}catch(err){error(err);}};
// Aviso de hallazgos críticos arriba de todo, hasta que alguien con permiso de evaluar lo marca como visto.
async function loadCriticalNotice(){
  const box=el("critical-notice");
  let lista;
  try{({avisos:lista}=await api("/api/avisos"));}catch{box.hidden=true;return;}  // p. ej. lector sin listados
  if(!lista.length){box.hidden=true;return;}
  const total=lista.length;
  box.replaceChildren(node("strong",total===1?"Una evaluación terminó con hallazgos críticos":total+" evaluaciones terminaron con hallazgos críticos"));
  for(const a of lista.slice(0,3)){
    const row=node("div","");row.className="row";
    const p=a.prioridades,partes=[p.P0&&p.P0+" P0",p.P1&&p.P1+" P1",p.critica&&p.critica+" de severidad crítica"].filter(Boolean).join(", ");
    row.append(link((a.source_name||a.evaluation_id)+(a.branch?" ("+a.branch+")":""),"#live/"+a.evaluation_id),node("span",a.criticos+(a.criticos===1?" crítico: ":" críticos: ")+partes+(a.nuevos?" · "+a.nuevos+" nuevos":"")));
    if(canScan)row.append(action("Marcar como visto",async()=>{await post("/api/avisos/"+a.evaluation_id+"/visto",{});await loadCriticalNotice();}));
    box.append(row);
  }
  if(total>3)box.append(node("p","Y "+(total-3)+" más."));
  box.hidden=false;
}
settingsForm("dojo-settings",()=>post("/api/settings/defectdojo",{url:el("dojo-url").value.trim(),product_type:el("dojo-product-type").value.trim(),mode:el("dojo-mode").value}));
async function opcional(fn){try{return await fn();}catch(err){console.warn("Recurso opcional no disponible:",err.message);return null;}}
// Inicio y Evaluaciones del lector: sin listados, con el motivo a la vista en lugar de un error.
function inicioSoloEnlaces(){
  const aviso="Tu perfil de lector abre las evaluaciones de tus productos desde un enlace directo. Pedile el enlace a quien la lanzó.";
  el("todo").replaceChildren(node("li",aviso));
  for(const id of ["hallazgos-title","scope-bar","scope","metrics","priority-panel","dash-panels","history-filters"])el(id).hidden=true;
  el("history-count").textContent=aviso;
}
async function start(user){
  if(user.must_change_password){
    // Hasta cambiar la contraseña inicial el Core rechaza todo lo demás.
    el("login").hidden=true;el("workspace").hidden=true;el("password-form").hidden=false;el("error").textContent="";
    return;
  }
  el("password-form").hidden=true;
  el("login").hidden=true;el("workspace").hidden=false;el("logout").hidden=false;el("error").textContent="";
  canScan=user.permissions.includes("evaluar");canConfigure=user.permissions.includes("ajustes");
  canApprove=user.permissions.includes("aprobar");canDraft=user.permissions.includes("borrador");setArchitecturePermissions(user.permissions);
  el("approvals-nav").hidden=!canDraft;
  el("new-history").hidden=el("agenda-side").hidden=!canScan;
  // Administración es un modo de la consola (especificación v1, §2); sin «ajustes», Ajustes queda en el menú para Mi cuenta.
  el("settings-nav").hidden=canConfigure;el("modo-admin").hidden=!canConfigure;el("consola").hidden=false;
  el("identity").textContent=user.display||user.username;el("identity").dataset.user=user.username;el("global-search").hidden=false;el("sidebar").hidden=false;el("new-cta").hidden=!canScan;
  showView();
  // El lector solo abre evaluaciones e informes de su alcance por enlace directo: el Core le deniega listados y vistas agregadas.
  const soloEnlaces=user.role==="lector";
  el("rutas-entorno").hidden=!canConfigure;
  if(!soloEnlaces){loadCriticalNotice();clearInterval(loadCriticalNotice.t);loadCriticalNotice.t=setInterval(loadCriticalNotice,60000);}
  // Lo opcional no corta el arranque: los proveedores Git solo hacen falta para crear evaluaciones o configurarlos.
  if(canScan||canConfigure)await opcional(async()=>setProviders(await api("/api/v3/git-providers")));
  for(const form of el("ajustes").querySelectorAll("form[id$=-settings],#service-status"))form.closest("form,.tarjeta").hidden=!canConfigure;
  renderAccount(user);
  // El catálogo va primero: la administración (pruebas curl) lo usa para ofrecer repositorios.
  if(!soloEnlaces)await loadCatalog();
  // Inicio y Evaluaciones no dependen de la administración: se piden en paralelo para no esperar la cola de Ajustes (unas 20 consultas).
  const listados=soloEnlaces?null:refresh();
  if(listados)listados.catch(()=>{});  // el error se informa al esperarlo abajo
  await opcional(()=>loadAdministration(user.permissions));
  filterSettings();
  if(soloEnlaces)inicioSoloEnlaces();
  else await listados;
  showView();

}

el("login").onsubmit=async e=>{e.preventDefault();try{const credentials=Object.fromEntries(new FormData(e.target));if(typeof credentials.code==="string"&&!credentials.code.trim())delete credentials.code;if(document.body.dataset.ssh!=="true" && credentials.username==="admin" && credentials.password==="admin"){el("ssh-help").hidden=false;return;}const user=await post("/api/session",credentials);e.target.reset();el("login-code").hidden=true;await start(user);}catch(err){if(err.mfa){el("login-code").hidden=false;el("login-code").querySelector("input").focus();}error(err);}};
el("password-form").onsubmit=async e=>{e.preventDefault();try{const user=await post("/api/session/password",{current_password:el("pw-current").value,new_password:el("pw-new").value});e.target.reset();await start(user);}catch(err){error(err,e.target.querySelector("button"));}};
el("logout").onclick=async()=>{try{await post("/api/session/logout",{});location.reload();}catch(e){error(e);}};
for(const id of ["reference","from-date","to-date","only-production"])el(id).onchange=()=>overview().catch(error);
el("copy").onclick=()=>navigator.clipboard.writeText(summary).then(()=>el("copy").textContent="Resumen copiado").catch(error);
function wizard(step){
  el("prepare").hidden=step!==1;
  el("plan").hidden=step===1;
  el("technology-step").hidden=step!=="tech";
  el("control-step").hidden=step!==2;
  el("confirmation").hidden=step!==3;
  if(step!==1)el("plan").querySelector(":scope > :not([hidden]) h2").focus();
}
el("change-source").onclick=()=>wizard("tech");
el("change-controls").onclick=()=>wizard(2);
el("review-checks").onclick=el("confirm-step").onclick=()=>wizard(3);
function resetPlan(){
  wizard(1);inspectSequence++;input=null;
  for(const notice of el("nuevo").querySelectorAll(".action-notice"))notice.textContent="";
  el("inspect-source").disabled=false;el("inspect-source").textContent="Analizar contenido";
}
function clearNewEvaluation(){
  resetPlan();
  el("prepare").reset();
  el("run-priority").value="normal";el("run-dojo").checked=false;
  for(const id of ["project","branch","file"])el(id).value="";
  el("repo").value="";delete el("repo").dataset.auto;
  el("plan").hidden=true;el("error").textContent="";
  el("motors").replaceChildren();el("profile").replaceChildren();el("plan-summary").replaceChildren();preparedName="";
  changeOrigin();
}
function changeOrigin(){
  resetPlan();const provider=providerValue(),archive=esArchivo(provider);
  if(el("repo").dataset.auto===el("repo").value)el("repo").value="";
  delete el("repo").dataset.auto;
  el("source-fields").hidden=!provider;el("project").value="";el("file").value="";
  const [nombre,ejemplo]=origenGit(provider);
  el("git-label").textContent="URL del repositorio en "+nombre;el("project").placeholder=ejemplo;
  el("file").accept=provider==="openapi-spec"?".yaml,.yml,.json":".zip,.tar.gz,.tgz";
  el("archive-label").textContent=provider==="openapi-spec"?"Especificación OpenAPI (YAML o JSON) · hasta 10 MiB":"Archivo ZIP o tar.gz · hasta 600 MiB";
  el("archive-field").hidden=!archive;el("archive-info").hidden=!archive;el("file-error").textContent="";el("file").required=archive;
  el("git-project").hidden=archive;el("git-token").hidden=archive;el("secret-alias-help").hidden=archive||!provider;el("git-history").hidden=archive;el("git-limit").hidden=archive||!provider;el("project").required=Boolean(provider)&&!archive;
  if(provider&&!archive)loadSecretAliases(provider);
};
// §2A: selector opcional de alias git* del entorno, con su último test (OK / UNVERIFIED / FAIL). Nunca valores.
async function loadSecretAliases(provider){
  const select=el("secret-alias");
  const anonimo=new Option("Sin credencial (solo repositorios públicos)","");
  select.replaceChildren(new Option("Consultando la bóveda…",""));
  try{
    const r=await api("/api/boveda?source_type="+encodeURIComponent(provider));
    select.replaceChildren(anonimo,
      ...r.secretos.map(s=>new Option(s.alias+" · "+(s.last_test==="FAIL"?"FAIL (falló la última prueba)":s.last_test),s.alias)));
  }catch(e){const aviso=new Option("No se pudo consultar la bóveda: "+e.message,"");aviso.disabled=true;select.replaceChildren(anonimo,aviso);}
}
for(const box of origins)box.onchange=changeOrigin;
for(const id of ["project","branch","secret-alias"])el(id).addEventListener("input",resetPlan);
// Mismo máximo que data.MAX_ZIP en el servidor, que es quien lo exige en última instancia.
const MAX_ARCHIVO=600*1024*1024;
const mib=bytes=>(bytes/1048576).toLocaleString("es-AR",{maximumFractionDigits:1})+" MiB";
function archivoDemasiadoPesado(file){
  return "«"+file.name+"» pesa "+mib(file.size)+" y supera el máximo de "+mib(MAX_ARCHIVO)+". Elegí un archivo de hasta "+mib(MAX_ARCHIVO)+" para continuar.";
}
el("file").onchange=()=>{
  resetPlan();el("file-error").textContent="";
  const file=el("file").files[0];
  if(!file)return;
  if(providerValue()==="openapi-spec"&&file.size&&!/\.(ya?ml|json)$/i.test(file.name)){
    el("file-error").textContent="Formato no admitido. Elegí la especificación OpenAPI en YAML o JSON.";
    el("file").value="";el("file").focus();return;
  }
  if(providerValue()!=="openapi-spec"&&(!file.size || !/\.(zip|tgz|tar\.gz)$/i.test(file.name))){
    el("file-error").textContent=!file.size?"El archivo está vacío. Elegí un ZIP o tar.gz con código.":"Formato no admitido. Elegí un archivo ZIP, tar.gz o tgz.";
    el("file").value="";el("file").focus();return;
  }
  if(file.size>MAX_ARCHIVO){
    // Se descarta la selección: con el campo vacío y obligatorio el formulario no avanza hasta elegir otro archivo.
    el("file-error").textContent=archivoDemasiadoPesado(file);
    el("file").value="";el("file").focus();
    return;
  }
  el("prepare").requestSubmit(el("prepare").querySelector("button"));
};
el("prepare").onsubmit=async e=>{e.preventDefault();const seq=++inspectSequence,provider=providerValue(),file=el("file").files[0],button=el("inspect-source");
  if(!esArchivo(provider)&&!el("project").value.trim().includes("/")){
    error(Error("Ingresá la URL HTTPS completa del repositorio, incluido el grupo y el nombre."),el("project"));
    el("project").focus();return;
  }
  button.textContent="Detectando tecnologías…";
  input=null;el("plan").hidden=true;el("error").textContent="";button.disabled=true;
  try{if(esArchivo(provider) && !file)throw Error("Elegí un archivo ZIP o tar.gz de hasta "+mib(MAX_ARCHIVO)+".");
    if(esArchivo(provider) && file.size>MAX_ARCHIVO){el("file-error").textContent=archivoDemasiadoPesado(file);el("file").value="";throw Error(archivoDemasiadoPesado(file));}
    const tipo=provider==="openapi-spec"?(/\.json$/i.test(file.name)?"application/vnd.oai.openapi+json":"application/vnd.oai.openapi"):/\.(tgz|tar\.gz)$/i.test(file?.name||"")?"application/gzip":"application/zip";
    const d=!esArchivo(provider) ? await post("/api/v3/inspect-git",{provider,project:el("project").value,branch:el("branch").value,secret_alias:el("secret-alias").value,history:el("git-history-check").checked}) : await api("/api/v3/inspect",{method:"POST",headers:{"Content-Type":tipo,"X-OMEGA-CSRF":"1"},body:file});
    if(seq!==inspectSequence)return;
    preparedName=esArchivo(provider)?file.name:el("project").value;
    input=d.input_id;const p=d.profile;
    el("confirmation").hidden=true;
    el("profile").replaceChildren(...[preparedName,p.archivos+" archivos",...p.lenguajes,...p.tecnologias,...p.marcos_iac].map(value=>node("span",value)));
    preparedRevision=d.commit||"";
    const fields=el("technology-fields");fields.replaceChildren();
    for(const [key,title] of [["lenguajes","Lenguajes"],["tecnologias","Manifiestos y tecnologías"],["marcos_iac","Marcos de infraestructura"]]){
      const area=node("fieldset",""),chips=node("div",""),entry=node("select","");
      entry.append(new Option("Elegí una opción",""));
      for(const value of (d.opciones||{})[key]||[])entry.append(new Option(value,value));
      area.append(node("legend",title),chips);chips.className="technology-tags";chips.dataset.field=key;
      const add=value=>{value=value.trim();if(!value||[...chips.children].some(b=>b.dataset.value===value))return;
        const button=action(value+" ×",()=>{button.remove();entry.focus();});button.setAttribute("aria-label","Quitar "+value);button.dataset.value=value;chips.append(button);};
      for(const value of p[key])add(value);
      area.append(field("Agregar tecnología",entry),action("Agregar",()=>{if(entry.value)add(entry.value);entry.value="";}));fields.append(area);
    }
    el("use-technologies").onclick=async()=>{
      const next=el("use-technologies");
      next.disabled=true;next.textContent="Buscando controles…";
      try{
        const changes=Object.fromEntries([...fields.querySelectorAll("[data-field]")].map(chips=>[chips.dataset.field,[...chips.children].map(b=>b.dataset.value)]));
        const updated=await post("/api/v3/revise-technologies",{...changes,input_id:input});
        if(seq!==inspectSequence)return;
        await renderScanChoices(updated,seq);
        if(seq===inspectSequence){wizard(2);updateRequestSummary();}
      }catch(err){if(seq===inspectSequence)error(err,next);}
      finally{next.disabled=false;next.textContent="Elegir controles";}
    };
    fields.append(action("Volver al origen",()=>{resetPlan();origins.find(box=>box.checked)?.focus();}));
    wizard("tech");
  }catch(err){if(seq===inspectSequence)error(err,button);}
  finally{if(seq===inspectSequence){button.disabled=false;button.textContent="Analizar contenido";}}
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
    el("profile").querySelector("strong")?.remove();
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
    const library=await api("/api/v3/variants");if(seq!==inspectSequence)return;
    variantLibrary=library;addScanVariants();
    for(const box of el("motors").querySelectorAll("input[type=checkbox]"))box.defaultChecked=box.checked;
    el("filter-checks").value="";filterChecks();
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
const FAILED_TEXT={failed:"falló",timed_out:"superó el tiempo límite",blocked:"bloqueado",cancelled:"cancelado",interrupted:"interrumpido",cleanup_failed:"falló la limpieza"};
const motorNames={checkov:"Checkov",cdxgen:"cdxgen",trivy:"Trivy · SCA","trivy-fs":"Trivy · archivos","trivy-image":"Trivy · imagen",semgrep:"Semgrep",dast:"DAST · validación experimental",
  // Mismas etiquetas que omega/extended.py CATALOG.
  opengrep:"Flujo de datos entre archivos · Opengrep",grype:"Grype",osv:"OSV-Scanner",bearer:"Bearer y Dataflow",presidio:"Microsoft Presidio",scorecard:"OpenSSF Scorecard",zizmor:"zizmor",guarddog:"GuardDog",nuget:"Paquetes NuGet sospechosos (experimental)",gitleaks:"Gitleaks",trufflehog:"TruffleHog"};
const FAILED_STATES=["failed","timed_out","blocked","cancelled","interrupted","cleanup_failed"];
const closedFailureLogs=new Set();
const SVG_NS="http://www.w3.org/2000/svg";
const svgEl=(tag,attrs,text)=>{const n=document.createElementNS(SVG_NS,tag);for(const[k,v]of Object.entries(attrs))n.setAttribute(k,v);if(text!=null)n.textContent=text;return n;};
const lineKind=s=>s==="succeeded"?"ok":s==="running"?"run":FAILED_STATES.includes(s)?"bad":"skip";
function metroMap(e,tasks,motors){
  const X0=120,DX=130,ROW=92,R=10,TOP=60;
  const deps=m=>(e.dependencies[m]||[]).filter(d=>motors.includes(d));
  const rows=[],seen=new Set();
  for(const m of motors){
    if(seen.has(m)||deps(m).length)continue;
    rows.push(m);seen.add(m);
    for(const c of motors)if(!seen.has(c)&&deps(c)[0]===m){rows.push(c);seen.add(c);}
  }
  for(const m of motors)if(!seen.has(m)){rows.push(m);seen.add(m);}
  const live=["queued","running","cancelling"].includes(e.state);
  const failedMotor=m=>tasks.some(t=>t.motor===m&&FAILED_STATES.includes(t.state));
  const stateOf=(m,key)=>tasks.find(t=>t.motor===m&&t.stage===key)?.state||(failedMotor(m)||!live?"omitted":"pending");
  const branched=m=>Boolean(deps(m)[0]&&rows.includes(deps(m)[0]));
  const xi=(m,k)=>branched(m)?2+k:k;
  const sx=(m,k)=>X0+DX*xi(m,k);
  const y=m=>TOP+rows.indexOf(m)*ROW;
  const endX=X0+DX*6;
  const svg=svgEl("svg",{viewBox:`0 0 ${endX+DX*0.8} ${TOP+rows.length*ROW}`,role:"img","aria-label":"Mapa de ejecución"});
  // Bifurcaciones: sale del Analizar del motor padre y baja al carril hijo.
  for(const m of rows)if(branched(m)){
    const p=deps(m)[0],x0=sx(p,1),y0=y(p),x1=sx(m,0),y1=y(m);
    svg.append(svgEl("path",{d:`M${x0} ${y0} C${x0+DX*0.5} ${y0}, ${x1-DX*0.5} ${y1}, ${x1} ${y1}`,class:"ln ln-"+lineKind(stateOf(m,"prepare"))}));
  }
  // Tramos horizontales de cada carril y cierre hacia la estación final.
  for(const m of rows){
    for(let k=0;k<3;k++)svg.append(svgEl("line",{x1:sx(m,k),y1:y(m),x2:sx(m,k+1),y2:y(m),class:"ln ln-"+lineKind(stateOf(m,phases[k+1][0]))}));
    svg.append(svgEl("line",{x1:sx(m,3),y1:y(m),x2:endX,y2:y(m),class:"ln ln-"+lineKind(stateOf(m,"cleanup"))}));
  }
  if(rows.length>1)svg.append(svgEl("line",{x1:endX,y1:y(rows[0]),x2:endX,y2:y(rows[rows.length-1]),class:"ln ln-skip"}));
  // Nombre de cada línea y estaciones.
  for(const m of rows){
    const label=(motorNames[m]||m)+(branched(m)?" · desde "+(motorNames[deps(m)[0]]||deps(m)[0]):"");
    svg.append(svgEl("text",{x:sx(m,0)-R,y:y(m)-R-10,class:"metro-line-name"},label));
    phases.forEach(([key,label],k)=>{
      const state=stateOf(m,key),cx=sx(m,k),cy=y(m);
      const g=svgEl("g",{class:"station st-"+lineKind(state)+(state==="failed"||FAILED_STATES.includes(state)?" is-failed":""),tabindex:"0","data-log-key":m+"-"+key});
      g.append(svgEl("title",{},label+" · "+(states[state]||FAILED_TEXT[state]||({pending:"Pendiente",omitted:"Sin ejecutar"})[state]||state)));
      g.append(svgEl("circle",{cx,cy,r:R}));
      const tt=tasks.find(t=>t.motor===m&&t.stage===key);
      if(tt?.duration_s!=null)g.append(svgEl("text",{x:cx,y:cy-R-6,class:"metro-dur"},tt.duration_s+" s"));
      g.append(svgEl("text",{x:cx,y:cy+R+16,class:"metro-phase"},label));
      const jump=()=>document.querySelector(`[data-log-key="${m}-${key}"].metro-log`)?.scrollIntoView({behavior:"smooth",block:"center"});
      g.addEventListener("click",jump);g.addEventListener("keydown",ev=>{if(ev.key==="Enter")jump();});
      svg.append(g);
    });
  }
  const mid=rows.length?y(rows[Math.floor((rows.length-1)/2)]):TOP;
  svg.append(svgEl("circle",{cx:endX,cy:mid,r:R+3,class:"st-ok metro-end"}),svgEl("text",{x:endX,y:mid+R+22,class:"metro-phase"},"Fin"));
  const wrap=node("div","");wrap.className="metro";wrap.append(svg);
  return wrap;
}
function failureLogs(tasks){
  const failures=tasks.filter(t=>FAILED_STATES.includes(t.state));
  if(!failures.length)return null;
  const box=node("section","");box.className="metro-logs";
  box.append(node("h3","Fallas"));
  for(const t of failures){
    const key=t.motor+"-"+t.stage,d=node("details","");
    d.className="metro-log";d.dataset.logKey=key;d.dataset.taskKey=key+"-falla";
    d.open=!closedFailureLogs.has(key);
    d.addEventListener("toggle",()=>{d.open?closedFailureLogs.delete(key):closedFailureLogs.add(key);});
    const stage=phases.find(([k])=>k===t.stage)?.[1]||t.stage;
    d.append(node("summary",(motorNames[t.motor]||t.motor)+" · "+stage+" · "+(FAILED_TEXT[t.state]||t.state)));
    if(t.detail)d.append(node("small",t.detail));
    const log=t.execution_details?.log;
    if(log){const pre=node("pre",log);pre.className="metro-log-text";d.append(pre);}
    if(t.execution_details)d.append(executionCard("Comando del Job",t.execution_details,t.execution_details.command));
    else if(!log)d.append(node("small","Sin registro del comando del Job."));
    box.append(d);
  }
  return box;
}
function drawWorkflow(e){
  const out=el("progress"),tasks=e.tasks||[],motors=e.motors||[];
  const active=tasks.filter(t=>t.state==="running");
  const vivo=ACTIVE.includes(e.state),conTareas=motors.filter(m=>tasks.some(t=>t.motor===m)||(e.artifacts||[]).some(x=>x.motor===m));
  out.replaceChildren(node("p",active.length?active.length+(active.length===1?" herramienta ejecutándose":" herramientas ejecutándose"):"Etapas de cada herramienta: preparar, analizar, recoger evidencia y liberar recursos."));
  // Terminada, solo se dibujan las herramientas que llegaron a correr.
  if(!vivo&&!conTareas.length)out.append(node("p","Ninguna herramienta llegó a ejecutarse."));
  else out.append(metroMap(e,tasks,vivo?motors:conTareas));
  if(!vivo&&conTareas.length<motors.length)out.append(node("p","Sin ejecutar: "+motors.filter(m=>!conTareas.includes(m)).map(m=>motorNames[m]||m).join(", ")+"."));
  const logs=failureLogs(tasks);
  if(logs)out.append(logs);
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
// Pestañas accesibles: tablist/tab, aria-selected, tabindex itinerante y flechas.
function tabMark(b,sel){b.setAttribute("role","tab");b.setAttribute("aria-selected",String(sel));b.tabIndex=sel?0:-1;}
function tabList(list){
  list.setAttribute("role","tablist");
  if(list.dataset.teclas)return;list.dataset.teclas="1";
  list.addEventListener("keydown",e=>{
    if(!["ArrowRight","ArrowLeft","Home","End"].includes(e.key))return;
    const t=[...list.querySelectorAll('[role="tab"]')],i=t.indexOf(document.activeElement);if(i<0)return;
    const n=e.key==="Home"?0:e.key==="End"?t.length-1:(i+(e.key==="ArrowRight"?1:-1)+t.length)%t.length;
    e.preventDefault();t[n].focus();t[n].click();
  });
}
window.omegaTabs={mark:tabMark,list:tabList};
// Confirmación propia (reemplaza a confirm()): <dialog> modal con el nombre de lo que se confirma.
function confirmar(texto,boton="Confirmar",peligro=false){
  return new Promise(resolve=>{
    const d=document.createElement("dialog");d.className="confirmar";d.setAttribute("aria-labelledby","confirmar-texto");
    const p=node("p",texto);p.id="confirmar-texto";
    const no=node("button","Cancelar"),si=node("button",boton);no.type=si.type="button";si.className=peligro?"danger":"primary";
    const fila=node("div","");fila.className="row";fila.append(no,si);d.append(p,fila);
    d.addEventListener("close",()=>{d.remove();resolve(d.returnValue==="ok");});
    no.onclick=()=>d.close("no");si.onclick=()=>d.close("ok");
    document.body.append(d);d.showModal();no.focus();
  });
}
// Entrada propia (reemplaza a prompt()): <dialog> modal con campo etiquetado, foco inicial, Escape cancela.
// opciones: {titulo, etiqueta, ayuda, tipo, boton, peligro, validar(valor)->mensaje de error o ""}. Resuelve el valor o null.
function pedir(o){
  return new Promise(resolve=>{
    const d=document.createElement("dialog");d.className="confirmar pedir";d.setAttribute("aria-labelledby","pedir-titulo");
    const f=document.createElement("form");f.noValidate=true;
    const t=node("h2",o.titulo);t.id="pedir-titulo";
    const l=document.createElement("label");l.append(o.etiqueta);
    const i=document.createElement("input");i.type=o.tipo||"text";i.required=true;i.autocomplete=i.type==="password"?"new-password":"off";
    i.id="pedir-campo";l.append(i);
    const msg=node("p","");msg.id="pedir-error";msg.className="pedir-error";msg.setAttribute("role","alert");
    i.setAttribute("aria-describedby",o.ayuda?"pedir-ayuda pedir-error":"pedir-error");
    const no=node("button","Cancelar"),si=node("button",o.boton||"Aceptar");no.type="button";si.type="submit";si.className=o.peligro?"danger":"primary";
    const fila=node("div","");fila.className="row";fila.append(no,si);
    f.append(t,l);if(o.ayuda){const a=node("p",o.ayuda);a.id="pedir-ayuda";a.className="pedir-ayuda";f.append(a);}f.append(msg,fila);d.append(f);
    let valor=null;
    f.onsubmit=e=>{e.preventDefault();const v=o.recortar===false?i.value:i.value.trim();const m=v?(o.validar?o.validar(v):""):"Completá el campo.";
      if(m){msg.textContent=m;i.setAttribute("aria-invalid","true");i.focus();return;}valor=v;d.close();};
    i.oninput=()=>{msg.textContent="";i.removeAttribute("aria-invalid");};
    no.onclick=()=>d.close();
    d.addEventListener("close",()=>{d.remove();resolve(valor);});
    document.body.append(d);d.showModal();i.focus();
  });
}
function avisar(texto){const o=el("run-notice");o.textContent=texto;o.hidden=false;clearTimeout(avisar.t);avisar.t=setTimeout(()=>{o.hidden=true;},8000);}
// Al cambiar de vista: título de la pestaña y foco en el h1, para que lo anuncie un lector de pantalla.
// Un SHA se acorta a 7 caracteres; otros valores («development») se muestran completos.
const versionCorta=v=>/^[0-9a-f]{40}$/i.test(String(v||""))?String(v).slice(0,7):String(v||"?");
async function loadNovedades(){
  const r=await api("/v3/novedades.json"),lista=el("novedades-lista"),aviso=el("novedades-aviso");
  lista.replaceChildren();
  el("novedades-version").textContent="Entorno "+r.entorno+" · versión "+versionCorta(r.commit||r.release)+(r.generado?" · generado "+r.generado:"")+". Estos son los últimos PRs incluidos en esta versión: si el tuyo no figura, todavía no llegó acá.";
  aviso.hidden=r.disponible;
  if(!r.disponible){aviso.textContent="No hay lista de novedades en esta versión (se genera al construir la imagen). La versión desplegada sigue siendo la indicada arriba.";return;}
  if(!r.cambios.length){aviso.hidden=false;aviso.textContent="Esta versión no incluye PRs mergeados.";return;}
  for(const c of r.cambios){
    const li=document.createElement("li");
    li.append(node("strong","#"+c.pr),node("span"," "+c.titulo+" "),node("small",String(c.fecha||"").slice(0,10)));
    lista.append(li);
  }
}
function anunciarVista(mover){
  const h=[...document.querySelectorAll("main h1")].find(x=>x.offsetParent&&x.textContent.trim());
  if(!h)return;document.title=h.textContent.trim()+" · OMEGA";
  if(mover){h.tabIndex=-1;h.focus({preventScroll:true});}
}
function action(text,fn){
  const b=node("button",text);b.type="button";b.onclick=async event=>{b.disabled=true;try{await fn(event);}catch(err){error(err,b);}finally{b.disabled=false;}};return b;
}
const ACTIVE=["queued","running","cancelling"],FAILED=["failed","timed_out","blocked","cancelled","interrupted","cleanup_failed"];
let runTab="resumen",currentRun="",dojoConfig=null;
function selectRunTab(name){
  runTab=name;
  for(const b of el("run-tabs").querySelectorAll("button"))tabMark(b,b.dataset.tab===name);
  for(const p of el("live").querySelectorAll("[data-panel]")){p.hidden=p.dataset.panel!==name;p.setAttribute("role","tabpanel");}
}
tabList(el("run-tabs"));
for(const b of el("run-tabs").querySelectorAll("button"))b.onclick=()=>{
  selectRunTab(b.dataset.tab);
  if(b.dataset.tab==="hallazgos"&&currentRun&&!el("run-results").querySelector("h2"))showEvidence(currentRun).catch(error);
};
function motorCause(task){
  const detail=task.detail||"",timing=task.execution_details?.pod_seconds;
  if(detail.includes("scheduler:"))return "";
  if(detail.includes("Unschedulable"))return "Kubernetes no encontró un nodo disponible. Revisá la capacidad y los requisitos del pod.";
  if(detail.includes("ImagePull"))return "No se pudo descargar la imagen. Revisá su disponibilidad y el acceso al registro.";
  if(detail.includes("OOMKilled"))return "El contenedor agotó la memoria. Revisá el límite antes de reintentar.";
  if(task.state==="blocked")return "Falta el resultado de una dependencia o se canceló la evaluación.";
  if(task.state==="timed_out"){
    if(timing?.running!=null)return "Se agotó el plazo del Job. El contenedor estuvo activo "+timing.running+" s.";
    if(timing?.startup!=null)return "Se agotó el plazo mientras arrancaba el contenedor. Revisá la imagen y los volúmenes.";
    return "Se agotó el plazo del Job. No se registró cuánto tiempo estuvo activo el contenedor.";
  }
  if(task.state==="cleanup_failed")return "No se confirmó la eliminación de los recursos temporales.";
  return "";
}
function motorRows(e){
  const live=ACTIVE.includes(e.state);
  return (e.motors||[]).map(m=>{
    const ts=(e.tasks||[]).filter(t=>t.motor===m),bad=ts.find(t=>FAILED.includes(t.state));
    const running=live&&ts.find(t=>t.state==="running"),received=(e.artifacts||[]).some(a=>a.motor===m);
    const state=bad?bad.state:running?"running":received?"succeeded":live?"queued":"omitted";
    const start=Date.parse(running?.started),activeSeconds=Number.isFinite(start)?Math.max(0,(Date.now()-start)/1000):0;
    const seconds=ts.reduce((s,t)=>s+(t.duration_s??(t===running?activeSeconds:0)),0);
    const stage=(bad||running)?.stage;
    return {motor:m,state,received,stage:etapas[stage]||stage,seconds:Math.round(seconds*10)/10,deps:e.dependencies?.[m]||[],
            functions:e.functions?.[m]||[],reason:bad?[motorCause(bad),bad.exit_code!=null?"Código de salida "+bad.exit_code:"",bad.detail].filter(Boolean).join(" · "):"",log:bad?.execution_details?.log||""};
  });
}
function retryableRun(e){
  return canScan&&["partial","failed","timed_out","interrupted"].includes(e.state);
}
function elapsed(e){
  const end=ACTIVE.includes(e.state)?Date.now():Date.parse(e.updated||e.created);
  const s=Math.max(0,Math.round((end-Date.parse(e.created))/1000));
  return s<60?s+" s":Math.floor(s/60)+" min "+(s%60)+" s";
}
const etapas={prepare:"preparando la fuente",deps:"preparando dependencias",scan:"analizando",collect:"recogiendo evidencia",cleanup:"liberando recursos"};
function estimate(e,rows){
  const hechas=rows.filter(r=>r.state==="succeeded"&&r.seconds>0),restantes=rows.filter(r=>!(r.state==="succeeded"||FAILED.includes(r.state)||r.state==="omitted"));
  if(!ACTIVE.includes(e.state)||!hechas.length||!restantes.length)return "";
  const promedio=hechas.reduce((t,r)=>t+r.seconds,0)/hechas.length,enCurso=Math.max(1,restantes.filter(r=>r.state==="running").length);
  const min=Math.max(1,Math.round(promedio*restantes.length/enCurso/60));
  return "Tiempo restante aprox. "+min+" min";
}
function drawProgress(e,rows){
  const ok=rows.filter(r=>r.state==="succeeded").length,fallidas=rows.filter(r=>FAILED.includes(r.state)).length,sin=rows.filter(r=>r.state==="omitted").length,box=el("run-progress");
  const bar=document.createElement("progress");bar.max=Math.max(rows.length,1);bar.value=ok+fallidas+sin;bar.setAttribute("aria-label","Herramientas finalizadas");
  const ahora=(e.tasks||[]).filter(t=>t.state==="running").map(t=>(motorNames[t.motor]||t.motor)+" · "+(etapas[t.stage]||t.stage));
  const partes=[rows.filter(r=>r.received).length+" de "+rows.length+" herramientas con resultado",fallidas&&fallidas+(fallidas===1?" falló":" fallaron"),sin&&sin+" sin ejecutar"].filter(Boolean).join(" · ");
  box.replaceChildren(node("strong",partes),bar,node("span",ACTIVE.includes(e.state)?"En curso hace "+elapsed(e):"Duración total "+elapsed(e)));
  const infrastructure = [...new Set((e.tasks||[]).filter(t=>FAILED_STATES.includes(t.state) && (t.detail||"").includes("scheduler:")).map(t=>t.detail.split(" · ")[0]))];
  if(infrastructure.length){
    const notice=node("p","Infraestructura: "+infrastructure.join(" · "));
    notice.className="aviso";box.append(notice);
  }
  if(ACTIVE.includes(e.state)){
    box.append(node("span",ahora.length?"Ahora: "+ahora.join(" · "):"Esperando un lugar para ejecutar…"));
    const tiempo=estimate(e,rows);if(tiempo)box.append(node("span",tiempo));
  }
  if(ACTIVE.includes(e.state)&&canScan&&e.state!=="cancelling")box.append(action("Cancelar evaluación",async()=>{
    if(!await confirmar("¿Cancelar la evaluación? Los resultados ya recibidos se conservan.","Cancelar evaluación",true))return;
    await post("/api/evaluations/"+encodeURIComponent(e.id)+"/cancel",{});
  }));
}
function drawSummary(e,rows){
  const out=el("run-summary");
  const summary=table(["Herramienta","Función","Estado y etapa","Duración","Depende de"],rows.map(r=>{
    const name=motorNames[r.motor]||r.motor;
    const status=node("div","");status.className="engine-status";
    const badge=node("span",states[r.state]||({omitted:"Sin ejecutar"})[r.state]||r.state);badge.className="run-badge";badge.dataset.state=r.state;
    status.append(badge);
    if(r.stage)status.append(node("small",r.stage));
    if(r.received&&FAILED.includes(r.state))status.append(node("small","Evidencia disponible"));
    if(retryableRun(e)&&!r.received){
      const retry=action("Reintentar "+name,()=>repeatRun(e.id,"missing",r.motor));
      status.append(retry);
      if(r.deps.length)status.append(node("small","Incluye sus dependencias"));
    }
    return [name,r.functions.join(" · ")||"—",status,r.seconds?r.seconds+" s":"—",r.deps.map(d=>motorNames[d]||d).join(", ")||"—"];
  }));
  const wrap=node("div","");wrap.className="engine-overview";wrap.tabIndex=0;wrap.setAttribute("role","region");wrap.setAttribute("aria-label","Progreso por herramienta");wrap.append(summary);
  const previous=out.querySelector(".engine-overview"),scroll=previous?.scrollLeft||0,focused=document.activeElement===previous;
  // El detalle por herramienta queda plegado cuando ya hay resultado: primero el veredicto, después la mecánica.
  const prev=out.querySelector("details.engine-detail");
  const detail=node("details","");detail.className="engine-detail";
  detail.open=prev?prev.open:ACTIVE.includes(e.state)||!["succeeded","partial"].includes(e.state);
  const con=rows.filter(r=>r.received).length;
  detail.append(node("summary","Detalle por herramienta · "+con+" de "+rows.length+" con resultado"),wrap);
  out.replaceChildren(detail);
  wrap.scrollLeft=scroll;
  if(focused)wrap.focus({preventScroll:true});
  for(const r of rows.filter(r=>FAILED.includes(r.state))){
    detail.append(node("p",(motorNames[r.motor]||r.motor)+" · "+[r.stage,FAILED_TEXT[r.state],r.reason].filter(Boolean).join(" · ")));
    if(r.log){const box=node("details","");box.append(node("summary","Últimas líneas del registro de "+(motorNames[r.motor]||r.motor)),node("pre",r.log));detail.append(box);}
  }
  const pending=rows.filter(r=>!r.received&&(FAILED.includes(r.state)||!ACTIVE.includes(e.state)));
  const coverage="Cobertura pendiente: "+(pending.map(r=>motorNames[r.motor]||r.motor).join(", ")||"Evaluación parcial");
  if(pending.length||e.state==="partial")detail.append(node("p",coverage));
  if(e.note&&e.state!=="succeeded")detail.append(node("small",e.note));
  const hallazgos=el("run-results");hallazgos.querySelector("[data-coverage]")?.remove();
  if(pending.length||e.state==="partial"){const alert=node("p",coverage);alert.dataset.coverage="1";alert.className="aviso";hallazgos.prepend(alert);}
  if(e.requested_by)out.append(node("p","Solicitado por "+e.requested_by+" · "+localTime(e.created)));
}
// Resultado de la evaluación: el mismo veredicto y temas del informe ejecutivo, arriba del detalle técnico.
const SEV_UNO={critica:"Crítica",alta:"Alta",media:"Media",baja:"Baja",info:"Info",informativa:"Info",indeterminada:"Indeterminada"};
const SEV_NOMBRE={critica:"Críticas",alta:"Altas",media:"Medias",baja:"Bajas",info:"Informativas"};
async function drawOutcome(e){
  const out=el("run-outcome");
  if(!["succeeded","partial"].includes(e.state)&&!(e.artifacts||[]).length){out.replaceChildren();return;}
  const r=await api("/api/evaluations/"+encodeURIComponent(e.id)+"/reports/ejecutivo?format=json");
  const s=r.summary||{};
  if(currentRun!==e.id||!s.veredicto)return;
  const chip=node("span",s.veredicto);chip.className="run-badge";
  chip.dataset.state=s.veredicto==="No apto"?"failed":s.veredicto==="Apto en lo evaluado"?"succeeded":"partial";
  const head=node("div","");head.className="card-head";head.append(node("h2","Resultado"),chip);
  const sev=Object.entries(s.severidades||{});
  const conteo=node("p",sev.length?sev.map(([k,n])=>n+" "+(SEV_NOMBRE[k]||k).toLowerCase()).join(" · "):"Sin hallazgos en lo evaluado.");
  out.replaceChildren(head,node("p",s.decision),conteo,node("p","Riesgo técnico: "+s.riesgo+(s.motivo_riesgo?" · "+s.motivo_riesgo:"")));
  const plazos=Object.entries(s.plazos||{}).filter(([k,n])=>n&&k!=="resuelto").map(([k,n])=>(PLAZO[k]?.[0]||k)+": "+n);
  if(plazos.length)out.append(node("p","Plazos de remediación: "+plazos.join(" · ")));
  const m=s.metricas;
  if(m?.resueltos)out.append(node("p","Tiempo mediano de resolución en esta rama: "+dias(m.mediana_dias_resolucion)+" ("+m.resueltos+" resueltos)"));
  if(s.temas?.length){
    const lista=node("ol","");lista.className="steps";
    for(const t of s.temas)lista.append(node("li",t.prioridad+" · "+t.tema+(t.hallazgos>1?" ("+t.hallazgos+" hallazgos)":"")));
    out.append(node("h3","Temas principales"),lista);
  }
  out.append(action("Ver todos los hallazgos",()=>el("run-tabs").querySelector('[data-tab="hallazgos"]').click()));
}
// Estado de los dos motores SAST, cada uno por su propia ejecución. `passes` es evidencia histórica: el SARIF unido de la
// imagen anterior de Semgrep traía el estado de sus dos pasadas en `omegaPasadas`, y Opengrep no corría como motor.
function sastEnginesStatus(ev,passes){
  const passNames={ok:"completado",partial:"parcial",failed:"falló"},rows=motorRows(ev);
  return [["semgrep","Semgrep"],["opengrep","Opengrep"]].map(([key,name])=>{
    const row=rows.find(r=>r.motor===key);
    // Las evaluaciones antiguas incluyen el motor como `omitted` al reconstruir su catálogo actual.
    // En ese caso conserva la evidencia omegaPasadas en lugar de ocultarla.
    if(row && !(row.state==="omitted" && passes))return name+": "+(states[row.state]||(row.state==="omitted"?"sin ejecutar":row.state)).toLowerCase();
    if(passes)return name+": "+(passNames[passes[key]]||"sin información")+" (evidencia anterior)";
    return name+": no seleccionado";
  }).join(" · ");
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
    const status=node("p","Consultando ejecución de Semgrep y Opengrep…");
    status.setAttribute("role","status");status.className="sast-engines";box.append(status);
    let passes=null,failed=false;
    if((ev.artifacts||[]).some(a=>a.motor==="semgrep")){
      // Evidencia histórica: el SARIF unido de la imagen anterior de Semgrep trae el estado de sus dos pasadas.
      try{
        const sarif=await api("/api/evaluations/"+encodeURIComponent(e.id)+"/artifacts/semgrep");
        passes=sarif.runs?.[0]?.properties?.omegaPasadas||null;
      }catch(err){status.textContent="No se pudo consultar el estado de Semgrep y Opengrep: "+err.message;failed=true;}
    }
    if(!failed)status.textContent=sastEnginesStatus(ev,passes);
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
  links.append(link("Abrir informe técnico",report(e.id)),link("Descargar PDF",report(e.id).replace("format=v3","format=pdf")),link("Contrato de ejecución","/api/evaluations/"+encodeURIComponent(e.id)+"/runtime-contract"));
  links.append(link("Descargar OpenAPI inferido", "/api/evaluations/"+encodeURIComponent(e.id)+"/reports/tecnico?format=openapi"));
  if(canConfigure)links.append(link("Ver contrato en Swagger", "/v3/api?evaluacion="+encodeURIComponent(e.id)));
  if(e.repository_id)links.append(link("Arquitectura del componente","#arquitectura/"+e.repository_id+"/"+e.id+"/"+e.id));
  out.append(links);
  // Informe ejecutivo y plan de remediación de la evaluación, en HTML, PDF y JSON (antes solo desde la Revisión SAE).
  const base="/api/evaluations/"+encodeURIComponent(e.id)+"/reports/";
  for(const [kind,title] of [["ejecutivo","Informe ejecutivo"],["remediacion","Plan de remediación"]]){
    const row=node("div","");row.className="row";
    row.append(node("span",title+":"),link("HTML",base+kind+"?format=html"),link("PDF",base+kind+"?format=pdf"),link("JSON",base+kind+"?format=json"));
    out.append(row);
  }
  await drawApprovalBox(e,out);
  await drawRawEvidence(e,out);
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
// Aprobación con cuatro ojos: quien prepara o envía una versión no puede decidirla (lo controla el Core).
const versionStates={borrador:"Borrador",en_revision:"En revisión",aprobado:"Aprobado, sin publicar",rechazado:"Rechazado",publicado:"Publicado"};
function versionActions(r,me,redraw){
  const box=node("div","");box.className="row";
  if(r.state==="borrador"&&canDraft)box.append(action("Enviar a revisión",async()=>{await post("/api/reports/"+r.id+"/submit",{});await redraw();}));
  if(r.state==="aprobado"&&canApprove)box.append(action("Publicar",async()=>{await post("/api/reports/"+r.id+"/publish",{});await redraw();}));
  if(r.state==="en_revision"&&!canApprove)box.append(node("span","Espera la decisión de un revisor."));
  if(r.state==="en_revision"&&canApprove){
    if([r.created_by,r.submitted_by].includes(me))box.append(node("span","La decide otra persona: vos la preparaste o la enviaste."));
    else{
      const form=node("details",""),reason=document.createElement("textarea");
      reason.setAttribute("aria-label","Justificación de la decisión");
      form.append(node("summary","Decidir"),node("p",r.partial?"Cobertura parcial: para aprobar justificá las limitaciones que aceptás (20 caracteres o más).":"Abrí el documento antes de decidir. Rechazar exige motivo."),reason);
      for(const decision of ["aprobar","rechazar"])form.append(action(decision==="aprobar"?"Aprobar":"Rechazar",async()=>{
        await post("/api/reports/"+r.id+"/review",{decision,justification:reason.value});await redraw();}));
      box.append(form);
    }
  }
  return box;
}
function versionRow(r,me,redraw,withEvaluation){
  const doc=link(r.title+" v"+r.version,"/api/reports/"+r.id+"/html");
  const row=[doc,versionStates[r.state]||r.state,r.created_by+(r.reviewed_by?" · decidió "+r.reviewed_by:""),versionActions(r,me,redraw)];
  if(withEvaluation)row.splice(1,0,link("Ver evaluación","#live/"+r.evaluation_id+"/informes"));
  return row;
}
async function drawApprovalBox(e,out){
  const box=node("div","");box.className="stack";out.append(box);
  const me=el("identity").dataset.user;
  async function paint(){
    const {reports}=await api("/api/evaluations/"+encodeURIComponent(e.id)+"/report-versions");
    box.replaceChildren(node("h3","Aprobación (cuatro ojos)"));
    box.append(reports.length?table(["Versión","Estado","Preparó","Acción"],reports.map(r=>versionRow(r,me,paint,false))):node("p","Sin versiones aprobables. Una versión congela el informe con su huella; la aprueba alguien distinto de quien la preparó."));
    if(!canDraft)return;
    const select=node("select","");select.setAttribute("aria-label","Tipo de informe");
    for(const [value,title] of [["tecnico","Evaluación técnica"],["ejecutivo","Informe ejecutivo"],["remediacion","Plan de remediación"]]){const o=node("option",title);o.value=value;select.append(o);}
    const row=node("div","");row.className="row";
    row.append(select,action("Crear versión para aprobar",async()=>{await post("/api/evaluations/"+encodeURIComponent(e.id)+"/reports/"+select.value+"/drafts",{});await paint();}));
    box.append(row);
  }
  try{await paint();}catch(err){box.append(node("p",err.message));}
}
// Al arrancar, showView corre dos veces (antes y después de cargar el catálogo) y cada vez pide la lista.
// Si los datos no cambiaron no se redibuja: así no se cierra la decisión que el revisor ya abrió ni se pierde
// la justificación escrita. Una respuesta vieja tampoco pisa a una más nueva.
async function loadApprovals(){
  const me=el("identity").dataset.user,out=el("approvals-list"),pedido=loadApprovals.n=(loadApprovals.n||0)+1;
  const lists=await Promise.all(["en_revision","aprobado","borrador"].map(state=>api("/api/reports?state="+state)));
  const reports=lists.flatMap(d=>d.reports),huella=JSON.stringify([me,reports]);
  if(pedido!==loadApprovals.n||(huella===loadApprovals.huella&&out.firstChild))return;
  loadApprovals.huella=huella;
  out.replaceChildren(reports.length?table(["Versión","Evaluación","Estado","Preparó","Acción"],reports.map(r=>versionRow(r,me,loadApprovals,true))):node("p","No hay informes pendientes de revisión ni de publicación."));
}
function drawActions(e,id){
  const actions=el("run-actions");actions.replaceChildren();
  if(ACTIVE.includes(e.state))return;
  if(["succeeded","partial"].includes(e.state)){
    const ver=link("Ver informe",report(id));ver.className="primary action";
    // Descargas y otros tipos de informe: en la pestaña Informes, no repetidos acá.
    actions.append(ver,action("Otros informes y descargas",()=>el("run-tabs").querySelector('[data-tab="informes"]').click()));
  }
  if(!canScan)return;
  const list=actions;
  const received=new Set(e.artifacts.map(a=>a.motor));
  if(retryableRun(e)&&e.motors.filter(m=>!received.has(m)).length>1)list.append(action("Reintentar motores sin evidencia",()=>repeatRun(id,"missing")));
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
  if(changed){currentRun=id;for(const k of ["run-actions","run-results","progress","run-outcome","run-summary","run-reports","run-progress","run-curls"])el(k).replaceChildren();}
  selectRunTab(path[0]==="#evidencia"?"hallazgos":path[2]==="informes"?"informes":changed?"resumen":runTab);
  let reportsDrawn=false, evidenceDrawn=false;
  async function poll(){
    try{
      const e=await api("/api/evaluations/"+encodeURIComponent(id));
      if(watch!==watching||route!==location.hash)return;
      const active=ACTIVE.includes(e.state),rows=motorRows(e);
      el("run-title").textContent=e.repository||e.source_name||"Evaluación";
      el("run-state").hidden=false;el("run-state").textContent=states[e.state]||e.state;el("run-state").dataset.state=e.state;
      el("run-context").textContent=[e.product,e.component,e.branch,e.revision&&"commit "+e.revision.revision.slice(0,12),localTime(e.created)].filter(Boolean).join(" · ");
      drawProgress(e,rows);drawSummary(e,rows);drawWorkflow(e);
      if(path[0]==="#evidencia"&&!evidenceDrawn){
        evidenceDrawn=true;
        showEvidence(id,path[2]||"").catch(error);
      }
      if(!active){
        if(id===followedRun)followedRun="";
        drawActions(e,id);
        if(!reportsDrawn){reportsDrawn=true;drawOutcome(e).catch(()=>{});drawCurls(id).catch(()=>{});await drawReports(e);}
        return;
      }
      drawActions(e,id);drawPartialReport(e);
      timer=setTimeout(poll,3000);
    }catch(err){if(route===location.hash)error(err);}
  }poll();
}
async function repeatRun(id,policy,motor){const ev=await post("/api/v3/repeat",{id,policy,motor});monitor(ev.id);}
// Plazo de remediación del hallazgo (omega/plazos.py): corre desde la primera evaluación que lo detectó.
const PLAZO={vencido:["Vencido","failed"],por_vencer:["Por vencer","partial"],en_plazo:["En plazo","succeeded"],resuelto:["Resuelto","succeeded"],exceptuado:["Con excepción vigente",""]};
const localDay=v=>new Date(v).toLocaleDateString("es-AR",{timeZone:"America/Argentina/Buenos_Aires"});
function plazoChip(f){
  const [texto,state]=PLAZO[f.plazo_estado]||[f.plazo_estado,""];
  const chip=node("span",texto);chip.className="run-badge";if(state)chip.dataset.state=state;
  const detalle=f.resuelto?"Corregido el "+localDay(f.resuelto):f.vence&&f.plazo_estado!=="exceptuado"?"Vence el "+localDay(f.vence)+" ("+f.due_days+" días desde el "+localDay(f.detectado)+")":"";
  const p=node("p","");p.append(chip,...(detalle?[" "+detalle]:[]));return p;
}
function findingRows(container,d,more,detail=false){
  for(const f of d.items){
    const article=node("article","");article.className="tarjeta";
    article.classList.add("finding-card");
    const title=findingTitle(f);
    const heading=node("h3",detail?title:"");
    if(!detail){
      const open=link(title,evidenceUrl(f));
      if(container.id==="search-findings")open.onclick=()=>{
        searchOrigin={route:location.hash,offset:searchOffset,href:open.hash};
      };
      heading.append(open);
    }
    const meta=node("p",[f.product,f.repository,f.branch,f.engine].filter(Boolean).join(" · "));
    if(f.severity){
      const badge=node("span",SEV_UNO[f.severity]||f.severity);badge.className="severity "+f.severity;
      if(meta.textContent)meta.append(" · ");
      meta.append(badge);
    }
    article.append(heading,meta);
    article.append(node("p",f.message && f.message!==title?f.message:"Regla · "+f.rule));
    const ubicacion=[f.path,f.line].filter(Boolean).join(":");
    if(ubicacion){const p=node("p","");p.append(node("code",ubicacion));article.append(p);}
    if(f.control)article.append(node("small","Control: "+f.control));
    if(f.plazo_estado)article.append(plazoChip(f));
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
    if(detail){
      const base="/api/evaluations/"+encodeURIComponent(f.run);
      const actions=node("div","");actions.className="row";
      if(f.engine && f.rule!=="control-no-ejecutado"){
        const raw=link("Descargar evidencia de "+(motorNames[f.engine]||f.engine),base+"/artifacts/"+encodeURIComponent(f.engine));
        raw.download=f.run+"-"+f.engine+".json";
        actions.append(raw);
      }
      actions.append(link("Plan de remediación de la evaluación",base+"/reports/remediacion?format=html"));
      const remedy=node("section","");remedy.className="finding-remedy";
      article.append(remedy);
      remedy.append(node("h3","Cómo remediarlo"),
        node("p",f.remediation||"El motor no indicó una corrección específica. Revisá la ubicación y la evidencia con el equipo responsable."),actions);
    }else if(f.remediation)article.append(node("p",f.remediation));
    container.append(article);
  }
  if(more)container.append(more);
}
async function showEvidence(id,fid="",offset=0){
  const route=location.hash,out=el("run-results");
  const notice=out.querySelector("[data-coverage]");
  if(!offset){
    const loading=node("p","Consultando hallazgos…");loading.setAttribute("role","status");
    out.replaceChildren(loading);
    if(notice)out.prepend(notice);
  }
  let d;
  try{d=await api("/api/v3/findings-search?"+new URLSearchParams({run:id,finding:fid,offset,group:"1"}));}
  catch(err){
    if(location.hash!==route)return;
    if(offset)throw err;
    out.replaceChildren(node("p",err.message),action("Volver a consultar",()=>showEvidence(id,fid)));
    if(notice)out.prepend(notice);
    return;
  }
  if(location.hash!==route)return;
  if(!offset){
    const heading=node("h2",fid?"Evidencia del hallazgo":"Hallazgos de la evaluación");
    out.replaceChildren(heading);
    if(fid)out.append(link("Todos los hallazgos de esta evaluación","#evidencia/"+encodeURIComponent(id)));
    if(notice)out.prepend(notice);
  }
  if(!d.total)out.append(node("p",fid?"Este hallazgo no está disponible.":"Sin hallazgos en los artefactos recibidos."));
  findingRows(out,d,offset+30<d.total?action("Ver más hallazgos",async e=>{const button=e.currentTarget;await showEvidence(id,fid,offset+30);button.remove();}):null,Boolean(fid));
  if(!offset && route.startsWith("#evidencia/") && runTab==="hallazgos"){
    const heading=out.querySelector("h2");heading.tabIndex=-1;heading.focus({preventScroll:true});
    heading.scrollIntoView({block:"center"});
  }
}
let searchGeneration=0;
async function browseFindings(offset=0,restoreHref=""){
  const seq=++searchGeneration,out=el("search-findings"),q=el("finding-term").value.trim();
  const params=new URLSearchParams({q,offset,current:location.hash.startsWith("#hallazgos/")?"0":"1"});
  for(const key of ["scope","from","to"])if(findingsScope[key])params.set(key,findingsScope[key]);
  if(findingsScope.production)params.set("production","1");
  for(const id of findingsScope.ids||[])params.append("ids",id);
  for(const key of ["severity","priority","product","repo","engine"])params.set(key,el("filter-"+key).value.trim());
  if(el("filter-kev").checked)params.set("kev","1");
  const d=await api("/api/v3/findings-search?"+params);
  if(seq!==searchGeneration)return;
  if(offset && offset>=d.total)return browseFindings();
  searchOffset=offset;
  out.replaceChildren(node("h2",d.total+" coincidencias"));
  findingRows(out,d,null);
  if(!d.total)out.append(node("p","Probá con menos filtros o con otra regla, ruta o herramienta."));
  if(restoreHref && currentView==="hallazgos"){
    const target=[...out.querySelectorAll("a")].find(a=>a.hash===restoreHref)||el("finding-term");
    target.focus();
  }
  if(offset)out.append(action("Anteriores",()=>browseFindings(Math.max(0,offset-30))));
  if(offset+30<d.total)out.append(action("Siguientes",()=>browseFindings(offset+30)));
}
el("all-findings").onsubmit=e=>{e.preventDefault();history.replaceState(null,"","#hallazgos");currentHash=location.hash;browseFindings().catch(error);};
function filterChecks(){
  const term=el("filter-checks").value.trim().toLowerCase();
  let count=0;
  for(const group of el("motors").querySelectorAll("fieldset")){
    const category=group.querySelector("legend").textContent;
    let matches=0;
    for(const box of group.querySelectorAll("input[type=checkbox]")){
      const label=box.closest("label");
      const visible=[category,box.value,box.dataset.motor,label.textContent].join(" ").toLowerCase().includes(term);
      label.hidden=!visible;
      const override=label.nextElementSibling;
      if(override?.querySelector("select[data-variant]"))override.hidden=!visible;
      if(visible)matches++;
    }
    group.hidden=!matches;
    count+=matches;
  }
  el("filter-result").textContent=!term?"":count?count+" coincidencias. El filtro conserva tu selección.":"Sin coincidencias. Cambiá el texto o presioná Escape para ver todos.";
}
el("filter-checks").oninput=filterChecks;
el("filter-checks").onkeydown=event=>{
  if(event.key==="Escape"){el("filter-checks").value="";filterChecks();}
};
el("clear-checks").onclick=()=>{
  for(const box of el("motors").querySelectorAll("input:checked"))box.checked=false;
  updateRequestSummary();
};
function restoreProductChecks(){
  if(el("scan-profile").value)return;
  for(const box of el("motors").querySelectorAll("input[type=checkbox]"))box.checked=box.defaultChecked;
  for(const choice of el("motors").querySelectorAll("select[data-variant]"))choice.value="";
  updateRequestSummary();
}
el("scan-profile").addEventListener("change",restoreProductChecks);
el("restore-checks").onclick=()=>el("scan-profile").dispatchEvent(new Event("change"));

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
  const available=el("motors").querySelectorAll("input[type=checkbox]:enabled").length;
  el("selection-help").textContent=!available?"No hay controles activos. Revisá las tecnologías o elegí otro origen.":
    selected.length?selected.length+" de "+available+" controles seleccionados en total.":"Elegí al menos un control o restaurá el perfil para continuar.";
  el("clear-checks").disabled=!selected.length;
  el("review-checks").disabled = el("confirm-step").disabled = el("run").disabled = el("plan-schedule").disabled = !selected.length;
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
for(const b of document.querySelectorAll(".modo button"))b.onclick=()=>{location.hash=b.dataset.modo==="admin"?"ajustes":"resumen";};
// Paso 3 del asistente: ahora, programada (cron) o compuerta de PR.
function wizardSummary(){
  const cuando=document.querySelector("input[name=cuando]:checked").value;
  el("run").hidden=cuando!=="now";el("plan-schedule").hidden=cuando!=="cron";el("pr-gate-help").hidden=cuando!=="pr-gate";
  const origen=document.querySelector("input[name=origen]:checked")?.value;
  const alias=el("secret-alias").selectedOptions[0];
  el("ws-rama").textContent=el("branch").value.trim()||"Por omisión";
  const archivo=el("file").files[0]?.name||"";
  el("ws-source").textContent=!origen?"—":origen==="archivo"?(/\.(tgz|tar\.gz)$/i.test(archivo)?ORIGENES.tar:ORIGENES.zip):ORIGENES[origen]||origen;
  el("ws-alias").textContent=origen&&!esArchivo(origen)?(alias?.value||"Anónimo (sin credencial)"):"—";
  el("ws-perfil").textContent=el("scan-profile").selectedOptions[0]?.textContent||"—";
  el("ws-cuando").textContent={now:"Ahora",cron:"Programada (cron)","pr-gate":"Compuerta de PR"}[cuando];
}
el("nuevo").addEventListener("change",wizardSummary);el("nuevo").addEventListener("input",wizardSummary);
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
  if(!d.items.length)out.append(node("p","Todavía no hay evaluaciones programadas."),link("Ir a Evaluaciones","#historial"));
  for(const r of d.items){const box=node("article","");box.className="tarjeta";
    box.append(node("h2",r.payload.source_name),node("p",[{once:"Una vez",weekly:"Semanal",daily:"Diaria",biweekly:"Cada 14 días",monthly:"Mensual"}[r.cadence],new Date(r.due).toLocaleString("es-AR",{timeZone:"America/Argentina/Buenos_Aires"})+" (AR)",{active:"Activa",paused:"Pausada",done:"Finalizada"}[r.state],r.note].filter(Boolean).join(" · ")),
    action("Reprogramar",()=>scheduleDialog(r.payload,r.payload.source_policy==="branch",r)));
    if(r.state==="active")box.append(action("Pausar",async()=>{await post("/api/v3/schedule-pause",{id:r.id,version:r.version});await loadAgenda();}));
    const change=async verb=>{await post("/api/v3/schedule-"+verb,{id:r.id,version:r.version});await loadAgenda();};
    if(r.state==="paused")box.append(action("Reanudar",()=>change("resume")));
    box.append(action("Eliminar",async()=>{if(await confirmar("¿Eliminar esta programación?","Eliminar programación",true))return change("delete");}));
    if(r.last_run)box.append(link("Última ejecución","#live/"+r.last_run));out.append(box);
  }
}
const severities=[["critica","Críticas","#ff687c"],["alta","Altas","#ffae59"],["media","Medias","#f1d361"],["baja","Bajas","#56d6ab"]];
const dateLabel=value=>new Date(value).toLocaleDateString("es-AR",{day:"numeric",month:"short",timeZone:String(value).length<=10?"UTC":"America/Argentina/Buenos_Aires"});
function table(headers,rows){
  const t=node("table",""),head=t.createTHead().insertRow(),body=t.createTBody();
  for(const h of headers){const th=node("th",h);th.scope="col";head.append(th);}
  for(const values of rows){const row=body.insertRow();for(const v of values){const td=row.insertCell();td.append(v instanceof Node?v:document.createTextNode(String(v??"—")));}}
  return t;
}
// Pruebas HTTP ad-hoc de la evaluación (omega/curls/evaluacion.py). La captura SVG se baja como texto y se vuelve a
// armar nodo por nodo con una lista blanca, igual que la que aplica el servidor (omega/curls/captura.py). Nunca se usa
// innerHTML ni se inserta el SVG recibido: la CSP de la aplicación (default-src 'none', sin img-src ni unsafe-inline)
// bloquea <img> y estilos en línea, y un SVG en línea hecho con createElementNS no carga recursos ni ejecuta scripts.
const SVG_ATRIBUTOS={svg:["width","height","viewBox","font-family","font-size","role"],title:[],rect:["x","y","width","height","fill"],line:["x1","y1","x2","y2","stroke","stroke-width"],text:["x","y","fill"]};
const SVG_VALOR={color:/^#[0-9a-f]{6}$/,numero:/^\d{1,6}$/,caja:/^0 0 \d{1,6} \d{1,6}$/,fuente:/^monospace$/,rol:/^img$/};
function valorSvgValido(atributo,valor){
  if(atributo==="fill"||atributo==="stroke")return SVG_VALOR.color.test(valor);
  if(atributo==="viewBox")return SVG_VALOR.caja.test(valor);
  if(atributo==="font-family")return SVG_VALOR.fuente.test(valor);
  if(atributo==="role")return SVG_VALOR.rol.test(valor);
  return SVG_VALOR.numero.test(valor);
}
function svgSeguro(texto){
  if(typeof texto!=="string"||texto.length>2000000||texto.includes("<!")||texto.includes("<?"))return null;
  const doc=new DOMParser().parseFromString(texto,"image/svg+xml");
  const raiz=doc.documentElement;
  if(doc.querySelector("parsererror")||raiz.localName!=="svg"||raiz.namespaceURI!==SVG_NS)return null;
  function copiar(origen){
    const permitidos=SVG_ATRIBUTOS[origen.localName];
    if(!permitidos||origen.namespaceURI!==SVG_NS)throw Error("elemento no permitido");
    const copia=document.createElementNS(SVG_NS,origen.localName);
    for(const a of origen.attributes){
      if(a.name==="xmlns"||a.name==="xml:space")continue;
      if(!permitidos.includes(a.name)||!valorSvgValido(a.name,a.value))throw Error("atributo no permitido");
    }
    for(const nombre of permitidos)if(origen.hasAttribute(nombre))copia.setAttribute(nombre,origen.getAttribute(nombre));
    if(origen.localName==="text")copia.setAttribute("xml:space","preserve");
    for(const hijo of origen.childNodes){
      if(hijo.nodeType===Node.TEXT_NODE&&["text","title"].includes(origen.localName))copia.append(document.createTextNode(hijo.nodeValue));
      else if(hijo.nodeType===Node.ELEMENT_NODE&&!["text","title"].includes(origen.localName))copia.append(copiar(hijo));
      else if(hijo.nodeType===Node.TEXT_NODE&&!hijo.nodeValue.trim())continue;
      else throw Error("contenido no permitido");
    }
    return copia;
  }
  try{return copiar(raiz);}catch{return null;}
}
const VEREDICTO_CURL={cumple:["Cumple","succeeded"],no_cumple:["No cumple","failed"],error:["Error: no se pudo ejecutar","partial"]};
function veredictoChip(v){const [texto,state]=VEREDICTO_CURL[v]||["Error","partial"];const chip=node("span",texto);chip.className="run-badge";chip.dataset.state=state;return chip;}
const SEVERIDAD_CURL={critica:"crítica",alta:"alta",media:"media",baja:"baja",informativa:"informativa"};
async function drawCurls(id){
  const {resultados}=await api("/api/evaluations/"+encodeURIComponent(id)+"/curls"),out=el("run-curls");
  out.replaceChildren();out.className="";
  if(!resultados.length)return;
  out.className="tarjeta stack";
  out.append(node("h2","Pruebas HTTP ad-hoc"),node("p","Pruebas HTTP que definió el equipo para este repositorio. Los secretos, cookies y tokens salen tapados."));
  for(const r of resultados){
    const card=document.createElement("details");card.className="curl-resultado";card.open=r.veredicto!=="cumple";
    const summary=document.createElement("summary");summary.append(node("strong",r.nombre)," ",veredictoChip(r.veredicto)," ",node("small","Severidad "+(SEVERIDAD_CURL[r.severidad]||r.severidad)+(r.bloqueante?" · BLOQUEANTE":"")));card.append(summary);
    const pasos=r.pasos.length?r.pasos:[{paso:"—",veredicto:r.veredicto,asercion:"",motivo:r.motivo,esperado:"",obtenido:""}];
    card.append(table(["Paso","Criterio","Esperado","Obtenido","Veredicto"],pasos.map(p=>[p.paso,p.asercion||p.motivo||"Todas las aserciones se cumplen",p.esperado||"—",p.obtenido||"—",veredictoChip(p.veredicto)])));
    if(r.captura_hash){
      const boton=document.createElement("button");boton.type="button";boton.textContent="Ver captura de la evidencia";
      const zona=document.createElement("div");zona.className="curl-captura";
      const aviso=node("output","");aviso.setAttribute("role","status");
      boton.onclick=async()=>{
        boton.disabled=true;aviso.textContent="Cargando captura…";
        try{
          const respuesta=await fetch("/api/evaluations/"+encodeURIComponent(id)+"/curls/"+encodeURIComponent(r.prueba_id)+"/captura.svg",{cache:"no-store"});
          if(!respuesta.ok)throw Error("No se pudo traer la captura (HTTP "+respuesta.status+").");
          const svg=svgSeguro(await respuesta.text());
          if(!svg)throw Error("La captura no pasó la verificación y no se muestra.");
          zona.replaceChildren(svg);aviso.textContent="";boton.hidden=true;
        }catch(err){aviso.textContent=err.message;boton.disabled=false;}
      };
      const bajar=link("Descargar SVG","/api/evaluations/"+encodeURIComponent(id)+"/curls/"+encodeURIComponent(r.prueba_id)+"/captura.svg");bajar.download="";
      card.append(node("p",""),boton," ",bajar,aviso,zona);
    }
    out.append(card);
  }
}
let trendPoints=[],trendCoords=[];
// Métricas de remediación del alcance (omega/plazos.py): resolución, plazos y abiertos por período.
const dias=n=>n==null?"—":String(n).replace(".",",")+" días";
function drawRemediacion(m){
  const out=el("remediacion");
  if(!m){out.replaceChildren(node("p","Sin datos de remediación."));return;}
  const p=m.plazos||{};
  const filas=[["Abiertos",m.abiertos],["Vencidos",p.vencido||0],["Por vencer",p.por_vencer||0],
    ["Tiempo mediano de resolución",m.resueltos?dias(m.mediana_dias_resolucion)+" ("+m.resueltos+" resueltos)":"Sin resueltos en el período"],
    ...Object.entries(m.resolucion_por_prioridad||{}).map(([k,v])=>["Resolución "+k,dias(v.mediana_dias)+" ("+v.resueltos+")"])];
  out.replaceChildren(table(["Métrica","Valor"],filas.map(([k,v])=>[k,String(v)])),
    node("p","Un hallazgo se da por resuelto cuando una evaluación posterior de la misma rama, en la que corrió su motor, ya no lo trae. Los plazos se cuentan desde la primera detección."));
}
function drawTrend(points,hoverIdx=-1){
  if(points!==trendPoints){trendPoints=points;el("trend-tip").hidden=true;}
  const canvas=el("trend-chart"),ctx=canvas.getContext("2d"),dpr=window.devicePixelRatio||1;
  const w=700,h=225;
  if(canvas.width!==Math.round(w*dpr)||canvas.height!==Math.round(h*dpr)){canvas.width=Math.round(w*dpr);canvas.height=Math.round(h*dpr);}
  ctx.setTransform(dpr,0,0,dpr,0,0);
  ctx.clearRect(0,0,w,h);ctx.font="14px system-ui";const left=40,right=w-43,top=18,bottom=h-34;
  const max=Math.max(1,...points.flatMap(p=>severities.map(([s])=>p.counts[s]||0)));
  const x=i=>points.length===1?(left+right)/2:left+(right-left)*i/(points.length-1),y=v=>bottom-v*(bottom-top)/max;
  for(const v of new Set([0,Math.round(max/2),max])){
    ctx.strokeStyle=getComputedStyle(document.documentElement).getPropertyValue("--stroke").trim();ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(left,y(v));ctx.lineTo(right,y(v));ctx.stroke();
    ctx.fillStyle=getComputedStyle(document.documentElement).getPropertyValue("--muted").trim();ctx.fillText(String(v),2,y(v)+5);
  }
  trendCoords=points.map((p,i)=>({x:x(i),p}));
  if(hoverIdx>=0&&trendCoords[hoverIdx]){
    ctx.save();ctx.strokeStyle="#64b7ff66";ctx.setLineDash([4,4]);ctx.beginPath();
    ctx.moveTo(trendCoords[hoverIdx].x,top);ctx.lineTo(trendCoords[hoverIdx].x,bottom);ctx.stroke();ctx.restore();
  }
  ctx.textAlign="center";points.forEach((p,i)=>{ctx.fillStyle=getComputedStyle(document.documentElement).getPropertyValue("--muted").trim();ctx.fillText(dateLabel(p.date),x(i),h-4);});ctx.textAlign="left";
  for(const [key,,color] of severities){
    ctx.strokeStyle=color;ctx.fillStyle=color;ctx.lineWidth=2.5;let prior=null;
    points.forEach((p,i)=>{if(!p.lanes){prior=null;return;}const pt=[x(i),y(p.counts[key]||0)];
      if(prior){ctx.beginPath();ctx.moveTo(...prior);ctx.lineTo(...pt);ctx.stroke();}
      ctx.beginPath();ctx.arc(...pt,i===hoverIdx?5.5:3.5,0,2*Math.PI);ctx.fill();prior=pt;});
  }
  el("trend-key").replaceChildren(...severities.map(([k,name])=>{const s=node("span",name);s.className=k;return s;}));
  if(!points.some(p=>p.lanes))el("trend-key").append(node("p","Sin evidencia en este período."));
  el("trend-data").replaceChildren(table(["Fecha",...severities.map(x=>x[1]),"Abiertos al cierre"],points.map(p=>[dateLabel(p.date),...severities.map(([k])=>p.lanes?p.counts[k]||0:"—"),p.abiertos??"—"])));
}
el("trend-chart").addEventListener("mousemove",e=>{
  const c=el("trend-chart"),tip=el("trend-tip"),rect=c.getBoundingClientRect();
  if(!trendCoords.length||!rect.width)return;
  const mx=(e.clientX-rect.left)*(700/rect.width);
  let best=-1,dist=45;
  trendCoords.forEach((pt,i)=>{const d=Math.abs(pt.x-mx);if(d<dist){dist=d;best=i;}});
  drawTrend(trendPoints,best);
  if(best>=0&&trendPoints[best].lanes){
    const p=trendPoints[best];
    tip.replaceChildren(node("strong",dateLabel(p.date)),...severities.map(([k,n])=>node("div",n+": "+(p.counts[k]||0))));
    tip.style.left=Math.max(0,Math.min(rect.width-130,Math.max(6,(trendCoords[best].x/700)*rect.width-55)))+"px";
    tip.style.top="8px";tip.hidden=false;
  }else tip.hidden=true;
});
el("trend-chart").addEventListener("mouseleave",()=>{el("trend-tip").hidden=true;drawTrend(trendPoints,-1);});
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
  if(generation===libraryGeneration)loadReglas().catch(error);
}
el("control-product").onchange=()=>{el("control-result").textContent="";loadControls().catch(error);};
el("controls-form").onsubmit=async e=>{
  e.preventDefault();const b=e.submitter;b.disabled=true;
  try{await post("/api/v3/controls",{product:el("control-product").value,defaults:[...el("control-list").querySelectorAll(":checked")].map(x=>x.value)});el("control-result").textContent="Selección guardada para nuevas evaluaciones.";}
  catch(err){el("control-result").textContent=err.message;}finally{b.disabled=false;}
};
async function loadBacklog(){
  try {
    const {items}=await api("/api/v3/backlog");
    el("backlog-rows").replaceChildren(items.length?table(["Función","Tecnología","Evaluación","Rama","Fecha"],items.map(r=>[r.capability,r.technology,link(r.repository||r.source_name||r.evaluation_id,"#live/"+r.evaluation_id),r.branch||"—",dateLabel(r.created)])):node("p","Sin brechas registradas en las nuevas evaluaciones."));
  } catch(e){error(e);}
}
el("period").onchange=()=>overview().catch(error);
function search(){
  const box=el("results"),q=el("search-input").value.trim().toLocaleLowerCase("es");
  box.replaceChildren();box.hidden=!q;el("search-input").setAttribute("aria-expanded",String(!!q));if(!q||!catalogData){el("search-count").textContent="";return;}
  for(const n of catalogData.nodes.filter(n=>n.kind==="repository" && fullName(n.id).toLowerCase().includes(q)).slice(0,7)){
    const btn=action(fullName(n.id),()=>{
      el("view-scope").value="selected";
      for(const box of el("reference").querySelectorAll("input"))box.checked=runs.some(r=>r.id===box.value&&r.repository_id===n.id);
      location.hash="resumen";closeSearch();
      return overview();
    });
    box.append(btn);
  }
  for(const e of runs.filter(e=>(label(e)+" "+e.id).toLowerCase().includes(q)).slice(0,5)){
    const a=link(label(e),["succeeded","partial"].includes(e.state)?report(e.id):"#live/"+e.id);a.onclick=closeSearch;box.append(a);}
  const findingsLink=link("Buscar «"+q+"» en todos los hallazgos","#hallazgos/"+encodeURIComponent(q));findingsLink.onclick=closeSearch;box.append(findingsLink);
  el("search-count").textContent=(box.children.length-1)+" resultados directos y una búsqueda en todos los hallazgos";
}
function closeSearch(){el("search-input").value="";el("results").hidden=true;el("search-input").setAttribute("aria-expanded","false");el("search-count").textContent="";}
// Flechas: del campo al primer resultado y entre resultados.
el("global-search").addEventListener("keydown",e=>{
  if(!["ArrowDown","ArrowUp"].includes(e.key)||el("results").hidden)return;
  const items=[el("search-input"),...el("results").querySelectorAll("a,button")],i=items.indexOf(document.activeElement);
  if(i<0)return;e.preventDefault();items[Math.max(0,Math.min(items.length-1,i+(e.key==="ArrowDown"?1:-1)))].focus();
});
if(/Mac|iPhone|iPad/.test(navigator.platform))document.querySelector("#global-search kbd").textContent="⌘ K";
el("search-input").oninput=search;
document.addEventListener("keydown",e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"&&!el("global-search").hidden){e.preventDefault();el("search-input").focus();}if(e.key==="Escape")closeSearch();});

let settingsArea="controls",settingsChosen=false;
function selectSettings(area){
  settingsArea=area;settingsChosen=true;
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
  for(const group of el("settings-sections").querySelectorAll(".settings-group"))group.hidden=![...group.querySelectorAll("button")].some(b=>!b.hidden);
  for(const block of el("ajustes").querySelectorAll(":scope > [data-setting]")){
    const visible=!block.hidden && (q?matches(block):block.dataset.setting===settingsArea);
    block.classList.toggle("filter-miss",!visible);
    if(visible){
      count++;
      if(block.id==="coverage-backlog"&&!el("backlog-rows").childElementCount)loadBacklog();
      if(block.id==="platform-status"&&!q)renderPlatformStatus();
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
// La revisión GitOps cambia también cuando solo se modifica la infraestructura.
function actualizarVersion(){fetch("/api/version",{cache:"no-store"}).then(r=>r.json()).then(v=>{
  // Un solo punto de acceso por entorno: prod en https://<host>/ y desa en https://<host>:8443/.
  const actual=v.entorno==="desa"?"desa":"prod";
  document.getElementById("git-branch").textContent="Entorno: "+actual;
  for(const a of document.querySelectorAll(".rutas a[data-entorno]")){
    a.href=location.protocol+"//"+location.hostname+(a.dataset.entorno==="desa"?":8443":"")+"/";
    if(a.dataset.entorno===actual)a.setAttribute("aria-current","page");
  }
  const pie=document.getElementById("pie-version");
  if(pie){
    document.getElementById("pie-entorno").textContent="Entorno: "+actual;
    document.getElementById("pie-release").textContent="versión "+versionCorta(v.release);
    pie.hidden=false;
  }
  const el=document.getElementById("release");
  if(!el)return;
  const g=v.gitops;
  if(g){
    const listo=g.sync==="Synced"&&g.health==="Healthy";
    el.textContent="revisión "+g.revision.slice(0,7)+(listo?" · sincronizada":" · "+g.sync+" / "+g.health);
    el.title="GitOps: "+g.revision+" · Imagen construida desde: "+v.release;
  }else{
    el.textContent="revisión no disponible · imagen "+String(v.release||"?").slice(0,7);
    el.title="Imagen construida desde: "+v.release;
  }
}).catch(()=>{document.getElementById("release").textContent="revisión no disponible";});}
actualizarVersion();
setInterval(actualizarVersion,30000);

el("skip").onclick=e=>{e.preventDefault();const m=document.querySelector("main");m.tabIndex=-1;m.focus();};
