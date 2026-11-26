"use strict";
// Toda la interfaz se alimenta del Core v2. No se inyecta HTML procedente de repositorios.
const el = id => document.getElementById(id);
const safeState = {missing:"Sin evidencia",cleanup_failed:"Falló la limpieza",interrupted:"Interrumpida",queued:"En cola",running:"En ejecución",cancelling:"Cancelando",cancelled:"Cancelada",
  succeeded:"Finalizada",partial:"Parcial",blocked:"Bloqueada",failed:"Fallida",timed_out:"Tiempo agotado"};
const priorities = {critica:"Crítica",alta:"Alta",normal:"Normal",baja:"Baja"};
const pages = ["panel","evaluaciones","hallazgos","productos","informes","arquitectura","controles","aprobaciones","administracion"];
let cached = [];
let catalogNodes = [];
let latestDashboard = null;

const parentType = {institution:null,product:"institution",component:"product",repository:"component"};
function renderCatalogSelectors() {
  const repo = el("evaluation-repository");
  const previous = repo.value;
  repo.replaceChildren(node("option","Sin asociar"));
  repo.options[0].value="";
  for(const item of catalogNodes.filter(x=>x.kind==="repository")) {
    const component = catalogNodes.find(x=>x.id===item.parent_id);
    const product = catalogNodes.find(x=>x.id===component?.parent_id);
    const opt=node("option",[product?.name, component?.name, item.name].filter(Boolean).join(" / "));
    opt.value=item.id;repo.append(opt);
  }
  repo.value=catalogNodes.some(x=>x.id===previous)?previous:"";

  const parent = el("catalog-parent");
  const old = parent.value;
  parent.replaceChildren();
  const required = parentType[el("catalog-kind").value];
  if(!required){const opt=node("option","Sin padre"); opt.value="";parent.append(opt);parent.disabled=true;return;}
  parent.disabled=false;
  const options=catalogNodes.filter(x=>x.kind===required);
  if(!options.length){const opt=node("option","Primero registrá una entidad superior");opt.value="";parent.append(opt);return;}
  for(const item of options){const opt=node("option",item.name);opt.value=item.id;parent.append(opt);}
  parent.value=options.some(x=>x.id===old)?old:options[0].id;
}
let portfolioSnapshot="";
function renderPortfolios(groups) {
  const snapshot=JSON.stringify([groups,catalogNodes,currentUser?.role]);
  if(snapshot===portfolioSnapshot)return;
  portfolioSnapshot=snapshot;
  const selector=el("portfolio-component"),prev=selector.value;
  selector.replaceChildren();
  const nodes=new Map(catalogNodes.map(n=>[n.id,n]));
  for(const comp of catalogNodes.filter(n=>n.kind==="component")){
    selector.add(new Option([nodes.get(comp.parent_id)?.name,comp.name].filter(Boolean).join(" / "),comp.id));
  }
  if(nodes.has(prev))selector.value=prev;
  el("portfolio-form").hidden=!can("catalogo");
  const root=el("portfolio-list");root.replaceChildren();
  for(const group of groups){
    const block=node("details");block.append(node("summary",group.name+" · "+group.repositories.length+" repositorios"));
    for(const id of group.repositories){
      const repo=nodes.get(id);
      if(!repo)continue;
      const line=node("div"),history=node("button","Ver historial","mini");
      history.onclick=async()=>{
        try{
          const items=await api("/api/evaluations?repository="+encodeURIComponent(id));
          line.querySelector("ul")?.remove();
          const list=node("ul");
          if(!items.evaluations.length)list.append(node("li","Sin evaluaciones registradas"));
          for(const ev of items.evaluations){
            const entry=node("li"),open=node("button",runBranch(ev)+" · "+when(ev.created)+" · "+labelState(ev.state),"mini");
            open.onclick=()=>detail(ev.id);entry.append(open);list.append(entry);
          }
          line.append(list);
        }catch(e){alert(e.message);}
      };
      line.append(node("strong",repo.name+" "),history);block.append(line);
    }
    root.append(block);
  }
  if(!groups.length)root.append(node("p","Sin colecciones registradas."));
}
el("portfolio-form").onsubmit=async event=>{
  event.preventDefault();const form=event.currentTarget,status=form.querySelector("output");
  try{
    const repositories=form.elements.repositories.value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
    await post("/api/catalog/collections",{name:form.elements.namedItem("name").value,component:el("portfolio-component").value,repositories});
    form.elements.repositories.value="";status.textContent="Colección guardada";await refresh();
  }catch(e){status.textContent=e.message;}
};
function renderCatalog() {
  el("catalog-count").textContent=catalogNodes.length+" entidades";
  const area=el("catalog-tree");area.replaceChildren();
  if(!catalogNodes.length){area.append(node("p","Sin entidades. Creá primero una institución."));return;}
  const treeOrder={institution:0,product:1,component:2,repository:3};
  const names=new Map(catalogNodes.map(x=>[x.id,x]));
  for(const item of catalogNodes.slice().sort((a,b)=>treeOrder[a.kind]-treeOrder[b.kind]||a.name.localeCompare(b.name))) {
    const row=node("div","","catalog-row depth-"+treeOrder[item.kind]);
    row.append(node("strong",item.name));
    row.append(node("small",item.kind.toUpperCase()+" · "+(item.parent_id?(names.get(item.parent_id)?.name||"Padre no encontrado"):"RAÍZ")));
    area.append(row);
  }
}
el("catalog-kind").addEventListener("change",renderCatalogSelectors);
el("catalog-form").addEventListener("submit",async e=>{
  e.preventDefault();
  const status=el("catalog-status");status.textContent="Registrando…";
  const kind=el("catalog-kind").value;
  const parent_id=parentType[kind]?el("catalog-parent").value:null;
  try {
    const result=await api("/api/catalog",{method:"POST",
      headers:{"Content-Type":"application/json","X-OMEGA-CSRF":"1"},
      body:JSON.stringify({kind,name:el("catalog-name").value,parent_id})});
    status.textContent="Registrado: "+result.node.name;
    el("catalog-name").value="";
    await refresh();
  }catch(error){status.textContent="Error: "+error.message;}
});


function node(tag, textValue = "", className = "") {
  const item = document.createElement(tag);
  if(textValue !== undefined && textValue !== null) item.textContent = String(textValue);
  if(className) item.className = className;
  return item;
}
function labelState(value) { return safeState[value] || value; }
function when(value) {
  if(!value) return "No determinada";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "Fecha inválida" : d.toLocaleString("es-AR", {dateStyle:"short",timeStyle:"short"});
}
let currentUser = null;
const can = permission => Boolean(currentUser && currentUser.permissions.includes(permission));
async function api(path, opts={}) {
  const response = await fetch(path, {cache:"no-store",credentials:"same-origin",...opts});
  let body;
  try { body = await response.json(); } catch(_) { throw new Error("Respuesta no válida del Core"); }
  if(response.status === 401 && path !== "/api/session") { showLogin("La sesión venció. Ingresá nuevamente."); }
  if(!response.ok) throw new Error(body.error || "No se pudo completar la operación");
  return body;
}
const post = (path, body) => api(path, {method:"POST", headers:{"X-OMEGA-CSRF":"1","Content-Type":"application/json"},
  body:JSON.stringify(body || {})});
function badge(value) { return node("span",labelState(value),"status "+value); }
function navigate(name) {
  if(!pages.includes(name)) name = "panel";
  for(const view of document.querySelectorAll("[data-view]")) view.classList.toggle("hidden",view.dataset.view !== name);
  for(const link of document.querySelectorAll("[data-page]")) {
    const selected = link.dataset.page === name;
    link.classList.toggle("nav-active",selected);
    if(selected) link.setAttribute("aria-current","page"); else link.removeAttribute("aria-current");
  }
  for(const top of document.querySelectorAll("[data-top]")) {
    top.classList.toggle("top-active",top.dataset.top === (name === "administracion" ? "administracion" : "seguridad"));
  }
  document.title = "OMEGA v2 · "+(document.querySelector("#"+name+" h1")?.textContent || "Security Workspace");
}
function go(page) { location.hash = page; navigate(page); }
window.addEventListener("hashchange",()=>navigate(location.hash.slice(1)));
for(const btn of document.querySelectorAll("[data-goto]")) btn.addEventListener("click",()=>go(btn.dataset.goto));
for(const btn of document.querySelectorAll("[data-top]")) btn.addEventListener("click",()=>go(btn.dataset.top === "administracion" ? "administracion" : "panel"));
navigate(location.hash.slice(1));

function addField(parent, tag, value) {
  const td = node(tag,value);
  parent.append(td);
  return td;
}
function emptyRow(body, columns, message) {
  body.replaceChildren();
  const tr=node("tr"); const cell=node("td",message); cell.colSpan=columns;tr.append(cell);body.append(tr);
}
function runTitle(ev) {
  return [ev.product,ev.component,ev.repository || ev.source_name || "Fuente sin identificar"].filter(Boolean).join(" / ");
}
function runBranch(ev) { return ev.branch ? "Rama declarada · "+ev.branch : "Rama sin registrar"; }
function activity(items) {
  const root=el("recent-activity"); root.replaceChildren();
  if(!items.length) {root.append(node("p","No hay evaluaciones registradas en esta versión."));return;}
  for(const item of items) {
    const row=node("div","","activity-row");
    const text=node("div"), btn=node("button",runTitle(item));
    btn.type="button"; btn.addEventListener("click",()=>{go("evaluaciones");detail(item.id);});
    text.append(btn,node("small",runBranch(item)+" · "+when(item.created)+" · "+item.id));
    row.append(text,badge(item.state));root.append(row);
  }
}
function renderDashboard(r) {
  latestDashboard=r;
  el("metric-total").textContent=r.total;
  el("metric-active").textContent=r.active;
  el("metric-complete").textContent=r.complete_enabled;
  el("metric-engines").textContent=r.engine_count;
  el("metric-complete-label").textContent="FINALIZADAS CON "+r.engine_count+" ARTEFACTOS";
  el("metric-complete-detail").textContent=(r.engines||[]).join(" + ");
  document.querySelector(".sidebar-pill").textContent=r.engine_count+" motores: "+(r.engines||[]).join(", ");
  const caps=r.capabilities||[];
  const box=el("capability-coverage"); box.replaceChildren();
  for(const cap of caps){
    const row=node("div"); row.append(node("b",cap.name));
    row.append(node("span",cap.engines.length?cap.engines.join(" + "):"Ningún motor habilitado aporta esta capacidad"));
    row.append(node("strong",cap.engines.length?"Integrado · offline":"Sin cobertura",cap.engines.length?"green-text":"muted-text"));
    box.append(row);
  }
  el("metric-engines-detail").textContent=caps.filter(c=>!c.engines.length).length+" capacidades sin cobertura";
  el("database-status").textContent=(r.engines||[]).includes("trivy")
    ?"Trivy habilitado por digest; la fecha del snapshot figura en el lock de Git."
    :"Trivy no habilitado todavía. Ejecutá el workflow de bases para publicar el snapshot.";
  activity(r.latest||[]);
}
function table(items) {
  const body=el("evaluations");body.replaceChildren();
  el("evaluation-count").textContent=items.length+" registradas";
  if(!items.length){emptyRow(body,5,"Todavía no hay evaluaciones v2.");return;}
  for(const ev of items) {
    const tr=node("tr");
    const identity=node("td");
    identity.append(node("strong",runTitle(ev)),node("small",runBranch(ev)),node("small",ev.id));
    tr.append(identity);
    addField(tr,"td",priorities[ev.priority]||ev.priority);
    const td=node("td");td.append(badge(ev.state));tr.append(td);
    addField(tr,"td",when(ev.created));
    const actions=node("td");
    const view=node("button",["queued","running","cancelling"].includes(ev.state)?"Seguir en vivo":"Ver resultado","mini"); view.type="button";view.addEventListener("click",()=>detail(ev.id));actions.append(view);
    if(ev.state==="queued"||ev.state==="running") {
      const stop=node("button","Cancelar","mini danger");
      stop.type="button";stop.addEventListener("click",()=>cancelEvaluation(ev.id));actions.append(stop);
    }
    tr.append(actions);body.append(tr);
  }
}
function populateSelect(id,items) {
  const select=el(id);
  const original=select.value;
  select.replaceChildren(node("option","Seleccionar una evaluación..."));
  select.options[0].value="";
  for(const item of items) {
    const opt=node("option",runTitle(item)+" · "+runBranch(item)+" · "+labelState(item.state)+" · "+item.id);
    opt.value=item.id;select.append(opt);
  }
  select.value=items.some(i=>i.id===original)?original:"";
}
async function refresh() {
  try {
    const [r,stats,catalog,version] = await Promise.all([
      api("/api/evaluations"),api("/api/dashboard"),api("/api/catalog"),api("/api/version")]);
    catalogNodes=catalog.nodes||[];
    const release=String(version.release||"unknown").slice(0,12);
    el("release-label").textContent="Build "+release;
    el("release-footer").textContent=release;
    renderCatalogSelectors();
    renderCatalog();
    renderPortfolios(catalog.collections||[]);
    populateArchitectureRepositories();
    cached=r.evaluations;
    table(cached);
    renderDashboard(stats);
    populateSelect("finding-evaluation",cached);
    populateSelect("reports-evaluation",cached);
  } catch(error) {
    emptyRow(el("evaluations"),5,"Error de conexión: "+error.message);
    el("recent-activity").textContent="No se pudo consultar el Core: "+error.message;
  }
}
async function cancelEvaluation(id) {
  if(!window.confirm("¿Solicitar la cancelación de "+id+"? La finalización se confirma por separado.")) return;
  try {
    const r=await api("/api/evaluations/"+id+"/cancel",{method:"POST",headers:{"X-OMEGA-CSRF":"1"}});
    alert(r.requested?"Cancelación solicitada. Estado actual: "+labelState(r.state):"La evaluación ya no admite cancelación: "+labelState(r.state));
    await refresh();
  } catch(e) { alert("No se pudo cancelar: "+e.message); }
}
function downloadLink(eid,art) {
  const a=node("a",art.motor+" · Artefacto JSON original · SHA-256 "+art.sha256,"artifact-link");
  a.href="/api/evaluations/"+encodeURIComponent(eid)+"/artifacts/"+art.motor;
  a.download=eid+"-"+art.motor+".json";return a;
}
function insightSummary(insights) {
  const box=node("div","","detail-grid");
  const values=[
    ["Hallazgos Semgrep",insights.semgrep?String(insights.semgrep.count):"No ejecutado"],
    ["Componentes SBOM",insights.sbom?String(insights.sbom.count):"No disponible"],
    ["Motores con evidencia",insights.available.length+" / "+(insights.enabled||[]).length]
  ];
  for(const [name,val] of values) {const part=node("div","","detail-box");part.append(node("small",name),node("strong",val));box.append(part);}
  return box;
}
let activeRun = null;
let pollTimer = null;
function stopMonitor() {
  activeRun=null;
  clearTimeout(pollTimer);
}
const stageNames = {prepare:"Preparar",scan:"Analizar",collect:"Recoger evidencia",cleanup:"Limpiar"};
function drawMonitor(root,ev) {
  root.replaceChildren(node("h3",runTitle(ev)),node("p",runBranch(ev)+" · "+ev.id+" · "+when(ev.created),"meta"),badge(ev.state));
  if(ev.note) root.append(node("p",ev.note));
  const tasks=ev.tasks||[];
  const ongoing=["queued","running","cancelling"].includes(ev.state);
  if(!tasks.length) root.append(node("p",ongoing?"Esperando la primera etapa del worker.":"Sin etapas registradas."));
  const motors = new Set([...tasks.map(t=>t.motor),...(ongoing?(latestDashboard?.engines || []):[])]);
  const finished = [...motors].filter(motor=>tasks.some(t=>t.motor===motor && t.stage==="cleanup" && t.duration_s!=null));
  if(ongoing && motors.size) {
    const progress = node("progress");
    progress.max=motors.size;
    progress.value=finished.length;
    progress.setAttribute("aria-label","Motores que terminaron la limpieza");
    root.append(progress,node("p",finished.length+" de "+motors.size+" motores terminaron la limpieza.","helper"));
  }
  for(const motor of motors) {
    const group=node("section","","engine-track");
    group.append(node("strong",motor));
    const stages=node("div","","run-stages");
    for(const [stage,title] of Object.entries(stageNames)){
      const task=tasks.find(t=>t.motor===motor && t.stage===stage);
      const cell=node("div","","run-stage");
      cell.append(node("strong",title), task?badge(task.state):node("small","Sin registro"));
      if(task?.started)cell.append(node("small","Inicio "+when(task.started)));
      if(task?.duration_s!=null)cell.append(node("small","Duración "+task.duration_s+" s"));
      if(task?.state==="running"){
        const started=Date.parse(task.started);
        if(task.duration_s==null && Number.isFinite(started)) {
          cell.append(node("small","En curso hace "+Math.max(0,Math.floor((Date.now()-started)/1000))+" s"));
        }
        cell.append(node("small",task.heartbeat?"Última señal "+when(task.heartbeat):"Todavía sin señal registrada"));
      }
      if(task?.exit_code!=null)cell.append(node("small","Salida "+task.exit_code));
      if(task?.detail)cell.append(node("small",task.detail));
      stages.append(cell);
    }
    group.append(stages);root.append(group);
  }
  root.append(node("small","Consulta al Core · "+new Date().toLocaleTimeString("es-AR")));
}
function scheduleMonitor(eid,region) {
  clearTimeout(pollTimer);
  pollTimer=setTimeout(async()=>{
    if(activeRun!==eid || !currentUser || !region.isConnected)return;
    if(document.hidden || location.hash!=="#evaluaciones"){scheduleMonitor(eid,region);return;}
    try {
      const ev=await api("/api/evaluations/"+eid);
      if(activeRun!==eid || !region.isConnected)return;
      drawMonitor(region,ev);
      if(!["queued","running","cancelling"].includes(ev.state)){await detail(eid,false);return;}
    }catch(e){
      if(activeRun!==eid || !region.isConnected)return;
      const notice=region.querySelector(".retry-note") || node("p","","retry-note");
      notice.textContent="Última consulta fallida. Reintentando…";region.append(notice);
    }
    scheduleMonitor(eid,region);
  },3000);
}
async function detail(eid, focus=true) {
  stopMonitor(); activeRun=eid;
  if(focus)go("evaluaciones");
  el("detail").classList.remove("hidden");
  const box=el("detail-body");
  const region=node("div");
  box.replaceChildren(region);
  region.textContent="Cargando ejecución…";
  if(focus)el("detail").scrollIntoView({behavior:"smooth",block:"start"});
  try {
    const ev=await api("/api/evaluations/"+eid);
    if(activeRun!==eid || !region.isConnected)return;
    drawMonitor(region,ev);
    if(["queued","running","cancelling"].includes(ev.state))scheduleMonitor(eid,region);
    else {
      const report=node("section","","report-row");
      report.append(node("h3","Informe técnico de la ejecución"));
      const link=node("a","Abrir informe técnico","mini");
      link.href="/api/evaluations/"+encodeURIComponent(eid)+"/reports/tecnico";
      link.target="_blank";link.rel="noopener";
      const save=node("a","Descargar HTML","mini");save.href=link.href;save.download="informe-"+eid+".html";
      const pdf=node("a","Descargar PDF","mini");pdf.href=link.href+"?format=pdf";
      report.append(link,save,pdf);
      box.prepend(report);
    }
    const ins=await api("/api/evaluations/"+eid+"/insights");
    if(activeRun!==eid || !region.isConnected)return;
    box.append(insightSummary(ins));
    box.append(node("h3","DefectDojo"));
    try {
      const [cfg,hist]=await Promise.all([api("/api/settings/defectdojo"),api("/api/evaluations/"+eid+"/defectdojo")]);
      if(activeRun!==eid || !region.isConnected)return;
      for(const h of hist.sends) box.append(node("p",when(h.created)+" · "+h.state+" · "+h.findings+" hallazgos · "+h.detail+" · "+h.requested_by,"helper"));
      if(!hist.sends.length) box.append(node("p","Sin envíos.","helper"));
      if(cfg.listo&&can("aprobar")&&["succeeded","partial"].includes(ev.state)){
        const b=node("button","Enviar todos los hallazgos a DefectDojo","mini");b.type="button";
        b.addEventListener("click",async()=>{try{const r=await post("/api/evaluations/"+eid+"/defectdojo");alert(r.state+": "+r.detail);detail(eid);}catch(e){alert(e.message);}});
        box.append(b);
      } else if(!cfg.listo) box.append(node("p","Integración no configurada (Administración → DefectDojo).","helper"));
    } catch(e) { box.append(node("p","DefectDojo: "+e.message,"helper")); }
    box.append(node("h3","Artefactos originales"));
    if(!ev.artifacts.length)box.append(node("p","Todavía no hay evidencia recuperada de los motores."));
    for(const art of ev.artifacts)box.append(downloadLink(ev.id,art));
    box.append(node("p","Evidencia técnica de los motores habilitados, sin aprobación editorial ni valoración de riesgo.","helper"));
  }catch(e){if(activeRun===eid && region.isConnected){region.append(node("p","No se pudo actualizar: "+e.message));scheduleMonitor(eid,region);}}
}
el("close-detail").addEventListener("click",()=>{stopMonitor();el("detail").classList.add("hidden");});
el("refresh").addEventListener("click",refresh);
el("source").addEventListener("change",()=>el("zip-wrap").classList.toggle("hidden",el("source").value!=="zip"));
el("new-evaluation").addEventListener("submit",async event=>{
  event.preventDefault();
  const output=el("new-status");
  const button=event.currentTarget.querySelector('button[type="submit"]');
  output.textContent="Registrando evaluación...";button.disabled=true;
  try {
    let input_id="demo", source_name="";
    if(el("source").value==="zip"){
      const file=el("zip").files[0];if(!file)throw new Error("Seleccioná un ZIP");
      if(file.size>600*1024*1024)throw new Error("El ZIP supera 600 MiB");
      const upload=await api("/api/upload",{method:"POST",headers:{"X-OMEGA-CSRF":"1","Content-Type":"application/zip"},body:file});
      input_id=upload.input_id; source_name=file.name;
    }
    const result=await api("/api/evaluations",{method:"POST",
      headers:{"X-OMEGA-CSRF":"1","Content-Type":"application/json"},
      body:JSON.stringify({input_id,source_name,branch:el("run-branch").value.trim(),priority:el("priority").value,
        repository_id:el("evaluation-repository").value||null})});
    output.textContent="Registrada: "+result.id+" ("+labelState(result.state)+")";
    await detail(result.id);
    await refresh();
  }catch(e){output.textContent="Error: "+e.message;}
  finally{button.disabled=false;}
});
async function evidence(eid,mode) {
  const target= mode==="findings" ? el("findings-body") : el("reports-body");
  if(mode==="findings") el("finding-filters").hidden=true;
  if(!eid){
    if(mode==="findings")emptyRow(target,4,"Seleccioná una evaluación.");
    else target.textContent="Seleccioná una evaluación para consultar artefactos.";
    return;
  }
  try{
    const [ins,ev,normalized]=await Promise.all([
      api("/api/evaluations/"+eid+"/insights"),
      api("/api/evaluations/"+eid),
      api("/api/evaluations/"+eid+"/normalized")]);
    if(mode==="reports"){
      target.replaceChildren(insightSummary(ins));
      if(!ev.artifacts.length)target.append(node("p","Sin artefactos de motor recuperados."));
      for(const art of ev.artifacts)target.append(downloadLink(eid,art));
      target.append(node("h3","Informes de trabajo (sin aprobación)"));
      const reportable = ["succeeded","partial"].includes(ev.state);
      for(const [kind,label] of [
        ["ejecutivo","Informe Ejecutivo"],["tecnico","Evaluación Técnica"],
        ["remediacion","Plan de Remediación"]]) {
        const row=node("div","","report-row");
        row.append(node("strong",label));
        for(const [fmt,text] of [["html","HTML"],["pdf","PDF"],["json","JSON"]]){
          const a=node("a",text,"mini");
          a.href="/api/evaluations/"+eid+"/reports/"+kind+(fmt==="html"?"":"?format="+fmt);
          if(fmt==="html"){a.target="_blank";a.rel="noopener noreferrer";} else a.download=eid+"-"+kind+"."+fmt;
          row.append(a);
        }
        if(can("borrador")){
          const b=node("button","Crear borrador versionado","mini");b.type="button";b.disabled=!reportable;
          b.title=reportable?"Congela este contenido para revisión SAE":"Solo para evaluaciones finalizadas o parciales";
          b.addEventListener("click",async()=>{
            try{const v=await post("/api/evaluations/"+eid+"/reports/"+kind+"/drafts");
              alert("Borrador versión "+v.version+" creado ("+v.id+"). Continuá en Aprobaciones.");await renderApprovals();}
            catch(e){alert("No se pudo crear el borrador: "+e.message);}
          });
          row.append(b);
        }
        target.append(row);
      }
      target.append(node("p","Documentos de trabajo: sin firma SAE. Para aprobarlos, creá un borrador versionado. El informe parcial no cierra hallazgos previos.","helper"));
      return;
    }
    if(el("finding-evaluation").value!==eid)return;
    const sum=el("finding-summary");
    target.replaceChildren();
    const uncovered=Object.entries(normalized.coverage||{}).filter(([,v])=>v.estado!=="cubierta").map(([k,v])=>k+" ("+v.estado.replace("_"," ")+")");
    sum.textContent="Nivel de riesgo: "+(normalized.risk_level||"—")+" ("+(normalized.risk_reason||"")+"). "+
      Object.entries(normalized.priority_counts||{}).map(([k,v])=>k+": "+v).join(" · ")+". Cobertura no completa en: "+(uncovered.join(", ")||"ninguna")+". Hallazgos únicos normalizados: "+normalized.findings_count+
      " · Estado: "+normalized.status+
      " · Prioridad de negocio: pendiente de contexto SAE. Motores sin evidencia: "+
      (normalized.not_evaluated.join(", ")||"ninguno")+".";
    if(!normalized.findings.length){emptyRow(target,4,"Sin hallazgos únicos en los artefactos disponibles. No prueba ausencia de riesgo.");return;}
    const form=el("finding-filters");
    form.hidden=false;
    const records=normalized.findings.map(f=>({...f,text:[f.rule,f.path,f.message,f.remediation].filter(Boolean).join(" ")}));
    bindFindingsFilter(form,records,page=>{
      target.replaceChildren();
      if(!page.length)emptyRow(target,4,"Sin coincidencias.");
      for(const finding of page){
      const tr=node("tr");
      addField(tr,"td","["+(finding.capability||finding.engine)+"] "+finding.rule+" · "+finding.id.slice(0,8));
      addField(tr,"td",(finding.priority||"")+" · severidad "+finding.severity+
        (finding.en_kev?" · KEV":"")+(finding.epss!=null?" · EPSS "+Math.round(finding.epss*100)+" %":"")+(finding.nuevo?" · nuevo":""));
      addField(tr,"td",finding.path+(finding.line?":"+finding.line:""));
      addField(tr,"td",finding.message);
      target.append(tr);
      }
    });
  }catch(e){if(mode==="findings")emptyRow(target,4,"Error al recuperar evidencia: "+e.message);else target.textContent="Error: "+e.message;}
}
el("finding-evaluation").addEventListener("change",e=>evidence(e.target.value,"findings"));
el("reports-evaluation").addEventListener("change",e=>evidence(e.target.value,"reports"));
/* Sesión: la UI no muestra datos hasta que el Core confirma identidad y rol. */
function showLogin(message) {
  portfolioSnapshot="";el("portfolio-list").replaceChildren();
  stopMonitor(); el("detail").classList.add("hidden");
  currentUser = null;
  el("login-screen").classList.remove("hidden");
  fetch("/api/oidc/status",{cache:"no-store"}).then(r=>r.json()).then(s=>el("sso-login").classList.toggle("hidden",!s.enabled)).catch(()=>{});
  el("login-status").textContent = message || "";
  el("login-user").focus();
}
function applySession(user) {
  currentUser = user;
  el("login-screen").classList.add("hidden");
  el("session-user").textContent = user.display+" · "+user.role;
  document.body.classList.toggle("no-admin", !can("usuarios"));
  for(const form of [el("new-evaluation"),el("catalog-form")]) {
    if(!form) continue;
    for(const control of form.querySelectorAll("button,select,input")) control.disabled = !can(form.id==="catalog-form"?"catalogo":"evaluar");
  }
}
el("login-form").addEventListener("submit",async event=>{
  event.preventDefault();
  el("login-status").textContent="Verificando…";
  try {
    const user=await post("/api/session",{username:el("login-user").value.trim(),password:el("login-password").value});
    el("login-password").value="";
    applySession(user); await refreshAll();
  } catch(e) { el("login-status").textContent=e.message; }
});
el("logout").addEventListener("click",async()=>{
  try { await post("/api/session/logout"); } catch(_) {}
  showLogin("Sesión cerrada.");
});
const approvalLabels={borrador:"Borrador",en_revision:"En revisión",aprobado:"Aprobado",publicado:"Publicado",rechazado:"Rechazado"};
let pendingDecision=null;
async function renderApprovals() {
  const body=el("approvals-body");
  try {
    const state=el("approvals-filter").value;
    const r=await api("/api/reports"+(state?"?state="+encodeURIComponent(state):""));
    body.replaceChildren();
    if(!r.reports.length){emptyRow(body,5,"Sin versiones. Creá un borrador desde Informes y evidencia.");return;}
    for(const v of r.reports){
      const tr=node("tr");
      addField(tr,"td",v.id+" · v"+v.version);
      addField(tr,"td",v.title+" · "+v.evaluation_id+(v.partial?" · parcial":""));
      const st=node("td");st.append(node("span",approvalLabels[v.state]||v.state,"status "+v.state));tr.append(st);
      const trace=[["Preparó",v.created_by,v.created],["Envió",v.submitted_by,v.submitted],
        ["Decidió",v.reviewed_by,v.reviewed],["Publicó",v.published_by,v.published]]
        .filter(x=>x[1]).map(x=>x[0]+": "+x[1]+" · "+when(x[2])).join(" | ");
      addField(tr,"td",trace+(v.justification?" | Justificación: "+v.justification:"")+" | SHA-256 "+v.sha256.slice(0,16)+"…");
      const actions=node("td");
      for(const [fmt,text] of [["html","HTML"],["pdf","PDF"]]){
        const a=node("a",text,"mini");a.href="/api/reports/"+v.id+"/"+fmt;
        if(fmt==="html"){a.target="_blank";a.rel="noopener noreferrer";}else a.download=v.id+".pdf";
        actions.append(a);
      }
      const add=(label,fn,cls="mini")=>{const b=node("button",label,cls);b.type="button";b.addEventListener("click",fn);actions.append(b);};
      if(v.state==="borrador"&&can("borrador")) add("Enviar a revisión",()=>act(v.id,"submit"));
      const own=currentUser&&[v.created_by,v.submitted_by].includes(currentUser.username);
      if(v.state==="en_revision"&&can("aprobar")&&!own){
        add("Aprobar",()=>openDecision(v,"aprobar"));
        add("Rechazar",()=>openDecision(v,"rechazar"),"mini danger");
      }
      if(v.state==="en_revision"&&own) actions.append(node("small","Cuatro ojos: debe decidir otra persona","helper"));
      if(v.state==="aprobado"&&can("aprobar")) add("Publicar",()=>act(v.id,"publish"));
      tr.append(actions); body.append(tr);
    }
  } catch(e) { emptyRow(body,5,"No se pudieron consultar las versiones: "+e.message); }
}
async function act(rid,action,payload) {
  try { await post("/api/reports/"+rid+"/"+action,payload); await renderApprovals(); }
  catch(e) { alert("No se pudo completar: "+e.message); }
}
function openDecision(version,decision) {
  pendingDecision={version,decision};
  el("approval-decision").classList.remove("hidden");
  el("approval-decision-title").textContent=(decision==="aprobar"?"Aprobar ":"Rechazar ")+version.title+" v"+version.version+
    (version.partial?" · resultado parcial: justificación obligatoria":"");
  el("approval-justification").value=""; el("approval-status").textContent="";
  el("approval-justification").focus();
}
el("approval-cancel").addEventListener("click",()=>{pendingDecision=null;el("approval-decision").classList.add("hidden");});
el("approval-confirm").addEventListener("click",async()=>{
  if(!pendingDecision) return;
  try {
    await post("/api/reports/"+pendingDecision.version.id+"/review",
      {decision:pendingDecision.decision,justification:el("approval-justification").value});
    pendingDecision=null; el("approval-decision").classList.add("hidden"); await renderApprovals();
  } catch(e) { el("approval-status").textContent=e.message; }
});
el("approvals-filter").addEventListener("change",renderApprovals);
async function renderUsers() {
  if(!can("usuarios")) return;
  const body=el("users-body");
  try {
    const r=await api("/api/users"); body.replaceChildren();
    for(const u of r.users){
      const tr=node("tr");
      addField(tr,"td",u.username); addField(tr,"td",u.display);
      const roleCell=node("td"); const select=node("select","","role-select");
      for(const role of r.roles){const o=node("option",role);o.value=role;o.selected=role===u.role;select.append(o);}
      select.setAttribute("aria-label","Rol de "+u.username);
      select.addEventListener("change",()=>updateUser(u.username,{role:select.value}));
      roleCell.append(select); tr.append(roleCell);
      addField(tr,"td",(u.active?"Activo":"Inactivo")+(u.locked?" · bloqueado":""));
      const actions=node("td");
      const toggle=node("button",u.active?"Desactivar":"Activar","mini"+(u.active?" danger":""));toggle.type="button";
      toggle.addEventListener("click",()=>updateUser(u.username,{active:!u.active}));
      const reset=node("button","Restablecer contraseña","mini");reset.type="button";
      reset.addEventListener("click",()=>{const pw=window.prompt("Nueva contraseña para "+u.username+" (mínimo 12 caracteres):");
        if(pw) updateUser(u.username,{password:pw});});
      actions.append(toggle,reset); tr.append(actions); body.append(tr);
    }
  } catch(e) { emptyRow(body,5,"No se pudieron consultar usuarios: "+e.message); }
}
async function updateUser(username,changes) {
  try { await post("/api/users/"+encodeURIComponent(username),changes); } catch(e) { alert(e.message); }
  await renderUsers(); await renderAudit();
}
el("user-form").addEventListener("submit",async event=>{
  event.preventDefault();
  try {
    await post("/api/users",{username:el("user-name").value.trim(),display:el("user-display").value.trim(),
      role:el("user-role").value,password:el("user-password").value});
    el("user-status").textContent="Usuario creado."; event.currentTarget.reset();
    await renderUsers(); await renderAudit();
  } catch(e) { el("user-status").textContent=e.message; }
});
async function renderAudit() {
  if(!can("auditoria")) return;
  const body=el("audit-body");
  try {
    const r=await api("/api/audit"); body.replaceChildren();
    for(const ev of r.events.slice(0,200)){
      const tr=node("tr");
      for(const v of [when(ev.at),ev.actor,ev.action,ev.resource,ev.detail]) addField(tr,"td",v||"");
      body.append(tr);
    }
  } catch(e) { emptyRow(body,5,"No se pudo consultar la auditoría: "+e.message); }
}
async function renderIntel() {
  try {
    const st=await api("/api/settings/inteligencia");
    const line=(n,x)=>n+": "+(x?(x.ok?"al día "+when(x.fetched)+" · "+x.detail:"error · "+x.detail):"sin consultar todavía");
    el("intel-status").textContent=(st.enabled?"Activa. ":"Desactivada. ")+line("KEV",st.kev)+" — "+line("EPSS",st.epss);
    el("intel-toggle").textContent=st.enabled?"Desactivar consulta en línea":"Activar consulta en línea";
    el("intel-toggle").dataset.enabled=st.enabled?"1":"0";
    for(const b of [el("intel-toggle"),el("intel-refresh")]) b.disabled=!can("ajustes");
  } catch(e) { el("intel-status").textContent="No se pudo consultar: "+e.message; }
}
el("intel-toggle").addEventListener("click",async()=>{
  try { await post("/api/settings/inteligencia",{enabled:el("intel-toggle").dataset.enabled!=="1"}); } catch(e){ alert(e.message); }
  await renderIntel();
});
el("intel-refresh").addEventListener("click",async()=>{
  el("intel-status").textContent="Consultando CISA y FIRST…";
  try { await post("/api/settings/inteligencia/refresh"); } catch(e){ alert(e.message); }
  await renderIntel();
});
async function renderDojo() {
  try {
    const c=await api("/api/settings/defectdojo");
    el("dojo-url").value=c.url||""; el("dojo-type").value=c.product_type||"OMEGA"; el("dojo-mode").value=c.mode;
    el("dojo-chip").textContent=c.listo?"ACTIVO · "+c.mode.toUpperCase():(c.token_configurado?"SIN URL O DESACTIVADO":"FALTA TOKEN EN SECRET");
    for(const x of el("dojo-form").querySelectorAll("input,select,button")) x.disabled=!can("ajustes");
  } catch(e) { el("dojo-chip").textContent="ERROR"; }
}
el("dojo-form").addEventListener("submit",async ev=>{
  ev.preventDefault();
  try { await post("/api/settings/defectdojo",{url:el("dojo-url").value.trim(),product_type:el("dojo-type").value,mode:el("dojo-mode").value});
    el("dojo-status").textContent="Guardado."; } catch(e) { el("dojo-status").textContent=e.message; }
  await renderDojo();
});
async function renderSso() {
  if(!can("ajustes")) return;
  try {
    const c=await api("/api/settings/sso");
    el("sso-tenant").value=c.tenant||""; el("sso-client").value=c.client_id||""; el("sso-base").value=c.redirect_base||"";
    el("sso-enabled").value=c.enabled?"1":"0"; el("sso-redirect").textContent=c.redirect_uri;
    el("sso-chip").textContent=c.listo?"ACTIVO":(c.secret_configurado?"CONFIGURACIÓN INCOMPLETA":"FALTA SECRETO DEL CLIENTE");
  } catch(e) { el("sso-chip").textContent="ERROR"; }
}
el("sso-form").addEventListener("submit",async ev=>{
  ev.preventDefault();
  try { await post("/api/settings/sso",{tenant:el("sso-tenant").value.trim(),client_id:el("sso-client").value.trim(),
      redirect_base:el("sso-base").value.trim(),enabled:el("sso-enabled").value==="1"});
    el("sso-status").textContent="Guardado."; } catch(e) { el("sso-status").textContent=e.message; }
  await renderSso();
});
async function refreshAll() {
  await renderSso();
  await refresh(); await renderApprovals(); await renderUsers(); await renderAudit(); await renderIntel(); await renderDojo();
}
(async()=>{
  try { applySession(await api("/api/session")); await refreshAll(); }
  catch(_) { showLogin(""); }
})();
setInterval(()=>{if(!document.hidden&&currentUser)refresh();},12000);

/* Arquitectura: editor visual declarativo con control de revisión. No marca aprobaciones. */
const SVG_NS="http://www.w3.org/2000/svg";
let architectureDoc=null;
let architectureDirty=false;
let architectureDrag=null;

function uniqueDiagramId(prefix) {
  const values=new Uint8Array(8);
  window.crypto.getRandomValues(values);
  return prefix+"-"+Array.from(values,x=>x.toString(16).padStart(2,"0")).join("");
}
function populateArchitectureRepositories() {
  const select=el("architecture-repository");
  const previous=select.value;
  select.replaceChildren(node("option","Seleccionar un repositorio"));
  select.options[0].value="";
  for(const item of catalogNodes.filter(x=>x.kind==="repository")) {
    const opt=node("option",item.name+" · "+item.id.slice(0,10));
    opt.value=item.id;select.append(opt);
  }
  select.value=catalogNodes.some(x=>x.id===previous)?previous:"";
}
function svg(tag,attributes={}) {
  const elSvg=document.createElementNS(SVG_NS,tag);
  for(const [k,v] of Object.entries(attributes))elSvg.setAttribute(k,String(v));
  return elSvg;
}
function diagramStatus(message) {
  el("architecture-status").textContent=message;
}
function diagramChanged() {
  architectureDirty=true;
  diagramStatus("Cambios sin guardar");
}
function diagramSelects() {
  if(!architectureDoc)return;
  for(const id of ["architecture-edge-source","architecture-edge-target"]) {
    const item=el(id),old=item.value;
    item.replaceChildren();
    for(const n of architectureDoc.nodes){
      const opt=node("option",n.name);opt.value=n.id;item.append(opt);
    }
    item.value=architectureDoc.nodes.some(n=>n.id===old)?old:(architectureDoc.nodes[0]?.id||"");
  }
}
function diagramRender() {
  if(!architectureDoc)return;
  const canvas=el("architecture-canvas");
  canvas.replaceChildren();
  const defs=svg("defs");
  const arrow=svg("marker",{id:"arch-arrow",markerWidth:10,markerHeight:10,refX:9,refY:4,
    orient:"auto",markerUnits:"strokeWidth"});
  arrow.append(svg("path",{d:"M 0 0 L 9 4 L 0 8 z",fill:"#778cd3"}));
  defs.append(arrow);canvas.append(defs);
  const map=new Map(architectureDoc.nodes.map(n=>[n.id,n]));
  for(const edge of architectureDoc.edges) {
    const a=map.get(edge.source),b=map.get(edge.target);
    if(!a||!b)continue;
    canvas.append(svg("line",{x1:a.x,y1:a.y,x2:b.x,y2:b.y,stroke:"#778cd3",
      "stroke-width":2,"marker-end":"url(#arch-arrow)"}));
    const label=svg("text",{x:(a.x+b.x)/2,y:(a.y+b.y)/2-8,
      fill:"#b7c4ea","text-anchor":"middle","font-size":12});
    label.textContent=edge.kind;canvas.append(label);
  }
  for(const n of architectureDoc.nodes) {
    const group=svg("g",{"data-id":n.id,class:"arch-node"});
    const colors={validado:"#50dca7",detectado:"#a69cff",inferido:"#f0ba72",no_determinado:"#71849d"};
    const rect=svg("rect",{x:n.x-70,y:n.y-28,width:140,height:56,rx:9,
      fill:n.kind==="control"?"#2c4555":(n.kind==="boundary"?"#1c2a3a":"#2a2b64"),stroke:colors[n.estado]||"#a69cff",
      "stroke-width":n.estado==="validado"?2.5:1.5,"stroke-dasharray":["detectado","inferido"].includes(n.estado)?"6 4":"none",
      opacity:n.vigente===false?0.45:1});
    const title=svg("text",{x:n.x,y:n.y-1,"text-anchor":"middle",fill:"#fafbff",
      "font-size":13,"font-weight":"600"});
    title.textContent=n.name.length>21?n.name.slice(0,19)+"…":n.name;
    const caption=svg("text",{x:n.x,y:n.y+17,"text-anchor":"middle",fill:"#b4bed8","font-size":10});
    caption.textContent=n.kind+" · "+(n.estado||"no_determinado").replace("_"," ")+(n.vigente===false?" · no vigente":"");
    group.append(rect,title,caption);
    group.addEventListener("pointerdown",e=>{
      if(e.button!==0)return;
      const p=diagramPointer(e);
      architectureDrag={id:n.id,dx:p.x-n.x,dy:p.y-n.y};
      canvas.setPointerCapture(e.pointerId);
      e.preventDefault();
    });
    canvas.append(group);
  }
  el("architecture-count").textContent=architectureDoc.nodes.length+" nodos · "+
    architectureDoc.edges.length+" relaciones";
  const target=el("architecture-node-list");target.replaceChildren();
  for(const n of architectureDoc.nodes) {
    const row=node("div","","arch-list-item");
    row.append(node("span",n.name+" ("+n.kind+" · origen "+(n.origin||"sae")+(n.evidence&&n.evidence.length?" · "+n.evidence.length+" evidencias":"")+
      (n.vigente===false?" · no redetectado":"")+")"));
    const state=node("select","","role-select");state.setAttribute("aria-label","Estado de "+n.name);
    for(const [v,t] of [["no_determinado","No determinado"],["inferido","Inferido"],["detectado","Detectado"],["validado","Validado"]]){
      const o=node("option",t);o.value=v;o.selected=(n.estado||"no_determinado")===v;
      o.disabled=(v==="detectado"&&n.estado!=="detectado")||(v==="validado"&&!can("aprobar")&&n.estado!=="validado");state.append(o);}
    state.addEventListener("change",()=>{n.estado=state.value;diagramChanged();diagramRender();});
    row.append(state);
    const remove=node("button","Eliminar","mini danger");remove.type="button";
    remove.addEventListener("click",()=>{
      architectureDoc.nodes=architectureDoc.nodes.filter(x=>x.id!==n.id);
      architectureDoc.edges=architectureDoc.edges.filter(x=>x.source!==n.id&&x.target!==n.id);
      diagramChanged();diagramRender();
    });
    row.append(remove);target.append(row);
  }
  diagramSelects();
  el("architecture-version").textContent="Revisión "+architectureDoc.revision+
    (architectureDoc.sha256?" · SHA-256 "+architectureDoc.sha256.slice(0,12):" · nueva");
}
function diagramPointer(event) {
  const canvas=el("architecture-canvas"),point=canvas.createSVGPoint();
  point.x=event.clientX;point.y=event.clientY;
  const inverse=canvas.getScreenCTM()?.inverse();
  return inverse?point.matrixTransform(inverse):{x:point.x,y:point.y};
}
el("architecture-canvas").addEventListener("pointermove",e=>{
  if(!architectureDrag||!architectureDoc)return;
  const p=diagramPointer(e);
  const current=architectureDoc.nodes.find(x=>x.id===architectureDrag.id);
  if(!current)return;
  current.x=Math.max(70,Math.min(890,Math.round(p.x-architectureDrag.dx)));
  current.y=Math.max(35,Math.min(525,Math.round(p.y-architectureDrag.dy)));
  diagramChanged();diagramRender();
});
function endArchitectureDrag(){architectureDrag=null;}
el("architecture-canvas").addEventListener("pointerup",endArchitectureDrag);
el("architecture-canvas").addEventListener("pointercancel",endArchitectureDrag);
async function openArchitecture() {
  const repo=el("architecture-repository").value;
  if(!repo){diagramStatus("Seleccioná un repositorio registrado");return;}
  if(architectureDirty&&!window.confirm("Hay cambios sin guardar. ¿Descartarlos?"))return;
  try{
    const [doc,evs]=await Promise.all([api("/api/architectures/"+repo),api("/api/evaluations?repository="+encodeURIComponent(repo))]);
    architectureDoc=doc;
    architectureDirty=false;
    const sel=el("architecture-evaluation");sel.replaceChildren();
    const done=(evs.evaluations||[]).filter(x=>["succeeded","partial"].includes(x.state));
    for(const x of done){const o=node("option",x.id+" · "+labelState(x.state)+" · "+when(x.created));o.value=x.id;sel.append(o);}
    if(!done.length){const o=node("option","Sin evaluaciones finalizadas de este repositorio");o.value="";sel.append(o);}
    el("architecture-reconcile").disabled=!done.length||!can("arquitectura");
    el("architecture-workspace").classList.remove("hidden");
    diagramStatus("Revisión "+doc.revision+" · "+Object.entries(doc.resumen||{}).map(([k,v])=>v+" "+k.replace("_"," ")).join(" · "));
    diagramRender();
  }catch(error){diagramStatus("Error: "+error.message);}
}
el("architecture-load").addEventListener("click",openArchitecture);
el("architecture-reload").addEventListener("click",openArchitecture);
el("architecture-node-form").addEventListener("submit",e=>{
  e.preventDefault();
  if(!architectureDoc)return;
  const name=el("architecture-node-name").value.trim();
  if(name.length<2)return;
  const n=architectureDoc.nodes.length;
  architectureDoc.nodes.push({id:uniqueDiagramId("n"),name,kind:el("architecture-node-kind").value,
    x:110+180*(n%4),y:95+115*(Math.floor(n/4)%4),provenance:"manual",validation:"sin_validar"});
  el("architecture-node-name").value="";
  diagramChanged();diagramRender();
});
el("architecture-edge-form").addEventListener("submit",e=>{
  e.preventDefault();if(!architectureDoc)return;
  const source=el("architecture-edge-source").value,target=el("architecture-edge-target").value;
  if(!source||!target||source===target){diagramStatus("Elegí dos nodos distintos");return;}
  const kind=el("architecture-edge-kind").value;
  if(architectureDoc.edges.some(x=>x.source===source&&x.target===target&&x.kind===kind)){
    diagramStatus("Esa relación ya existe");return;
  }
  architectureDoc.edges.push({id:uniqueDiagramId("e"),source,target,kind,
    provenance:"manual",validation:"sin_validar"});
  diagramChanged();diagramRender();
});
el("architecture-reconcile").addEventListener("click",async()=>{
  const repo=el("architecture-repository").value, eid=el("architecture-evaluation").value;
  if(!repo||!eid){alert("Elegí el repositorio y una evaluación finalizada.");return;}
  if(architectureDirty&&!window.confirm("Hay cambios sin guardar que se perderán al reconciliar. ¿Continuar?"))return;
  try{const r=await post("/api/architectures/"+repo+"/reconcile",{evaluation_id:eid});
    architectureDirty=false;
    await openArchitecture();
    diagramStatus("Reconciliado: "+r.agregados+" agregados, "+r.actualizados+" con evidencia nueva, "+r.no_redetectados+" no redetectados ("+r.detectados+" detectados)");
  }catch(e){alert("No se pudo reconciliar: "+e.message);}
});
el("architecture-save").addEventListener("click",async()=>{
  if(!architectureDoc)return;
  const button=el("architecture-save");button.disabled=true;
  diagramStatus("Guardando revisión…");
  try{
    const saved=await api("/api/architectures/"+architectureDoc.repository_id,{
      method:"POST",headers:{"Content-Type":"application/json","X-OMEGA-CSRF":"1"},
      body:JSON.stringify({revision:architectureDoc.revision,
        nodes:architectureDoc.nodes,edges:architectureDoc.edges})
    });
    architectureDoc=saved;architectureDirty=false;
    diagramStatus("Revisión "+saved.revision+" guardada, sin aprobación SAE");
    diagramRender();
  }catch(error){diagramStatus("No se guardó: "+error.message);}
  finally{button.disabled=false;}
});
