"use strict";
// Toda la interfaz se alimenta del Core v2. No se inyecta HTML procedente de repositorios.
const el = id => document.getElementById(id);
const safeState = {queued:"En cola",running:"En ejecución",cancelling:"Cancelando",cancelled:"Cancelada",
  succeeded:"Finalizada",partial:"Parcial",blocked:"Bloqueada",failed:"Fallida",timed_out:"Tiempo agotado"};
const priorities = {critica:"Crítica",alta:"Alta",normal:"Normal",baja:"Baja"};
const pages = ["panel","evaluaciones","hallazgos","productos","informes","arquitectura","controles","aprobaciones","administracion"];
let cached = [];
let latestDashboard = null;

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
async function api(path, opts={}) {
  const response = await fetch(path, {cache:"no-store",...opts});
  let body;
  try { body = await response.json(); } catch(_) { throw new Error("Respuesta no válida del Core"); }
  if(!response.ok) throw new Error(body.error || "No se pudo completar la operación");
  return body;
}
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
function activity(items) {
  const root=el("recent-activity"); root.replaceChildren();
  if(!items.length) {root.append(node("p","No hay evaluaciones registradas en esta versión."));return;}
  for(const item of items) {
    const row=node("div","","activity-row");
    const text=node("div"), btn=node("button",item.id);
    btn.type="button"; btn.addEventListener("click",()=>{go("evaluaciones");detail(item.id);});
    text.append(btn,node("small",priorities[item.priority]+" · "+when(item.created)));
    row.append(text,badge(item.state));root.append(row);
  }
}
function renderDashboard(r) {
  latestDashboard=r;
  el("metric-total").textContent=r.total;
  el("metric-active").textContent=r.active;
  el("metric-complete").textContent=r.complete_two_engines;
  el("metric-engines").textContent=r.engine_count;
  activity(r.latest||[]);
}
function table(items) {
  const body=el("evaluations");body.replaceChildren();
  el("evaluation-count").textContent=items.length+" registradas";
  if(!items.length){emptyRow(body,5,"Todavía no hay evaluaciones v2.");return;}
  for(const ev of items) {
    const tr=node("tr");
    addField(tr,"td",ev.id);
    addField(tr,"td",priorities[ev.priority]||ev.priority);
    const td=node("td");td.append(badge(ev.state));tr.append(td);
    addField(tr,"td",when(ev.created));
    const actions=node("td");
    const view=node("button","Ver evidencia","mini"); view.type="button";view.addEventListener("click",()=>detail(ev.id));actions.append(view);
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
    const opt=node("option",item.id+" · "+labelState(item.state));
    opt.value=item.id;select.append(opt);
  }
  select.value=items.some(i=>i.id===original)?original:"";
}
async function refresh() {
  try {
    const [r,stats] = await Promise.all([api("/api/evaluations"),api("/api/dashboard")]);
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
    ["Motores con evidencia",insights.available.length+" / 2"]
  ];
  for(const [name,val] of values) {const part=node("div","","detail-box");part.append(node("small",name),node("strong",val));box.append(part);}
  return box;
}
async function detail(eid) {
  try {
    const [ev,ins]=await Promise.all([api("/api/evaluations/"+eid),api("/api/evaluations/"+eid+"/insights")]);
    go("evaluaciones"); el("detail").classList.remove("hidden");
    const box=el("detail-body");box.replaceChildren();
    box.append(node("p",ev.id+" · "+labelState(ev.state)+" · "+when(ev.created),"meta"));
    if(ev.note) box.append(node("p","Observación técnica: "+ev.note));
    box.append(insightSummary(ins));
    box.append(node("h3","Artefactos originales"));
    if(!ev.artifacts.length)box.append(node("p","Todavía no hay evidencia recuperada de los motores."));
    for(const art of ev.artifacts)box.append(downloadLink(ev.id,art));
    box.append(node("p","Evidencia de dos motores, sin aprobación editorial ni valoración de riesgo.","helper"));
    el("detail").scrollIntoView({behavior:"smooth",block:"start"});
  }catch(e){alert("No se pudo obtener evidencia: "+e.message);}
}
el("close-detail").addEventListener("click",()=>el("detail").classList.add("hidden"));
el("refresh").addEventListener("click",refresh);
el("source").addEventListener("change",()=>el("zip-wrap").classList.toggle("hidden",el("source").value!=="zip"));
el("new-evaluation").addEventListener("submit",async event=>{
  event.preventDefault();
  const output=el("new-status");
  const button=event.currentTarget.querySelector('button[type="submit"]');
  output.textContent="Registrando evaluación...";button.disabled=true;
  try {
    let input_id="demo";
    if(el("source").value==="zip"){
      const file=el("zip").files[0];if(!file)throw new Error("Seleccioná un ZIP");
      if(file.size>20*1024*1024)throw new Error("El ZIP supera 20 MiB");
      const upload=await api("/api/upload",{method:"POST",headers:{"X-OMEGA-CSRF":"1","Content-Type":"application/zip"},body:file});
      input_id=upload.input_id;
    }
    const result=await api("/api/evaluations",{method:"POST",
      headers:{"X-OMEGA-CSRF":"1","Content-Type":"application/json"},
      body:JSON.stringify({input_id,priority:el("priority").value})});
    output.textContent="Registrada: "+result.id+" ("+labelState(result.state)+")";
    await refresh();
  }catch(e){output.textContent="Error: "+e.message;}
  finally{button.disabled=false;}
});
async function evidence(eid,mode) {
  const target= mode==="findings" ? el("findings-body") : el("reports-body");
  if(!eid){
    if(mode==="findings")emptyRow(target,4,"Seleccioná una evaluación.");
    else target.textContent="Seleccioná una evaluación para consultar artefactos.";
    return;
  }
  try{
    const [ins,ev]=await Promise.all([api("/api/evaluations/"+eid+"/insights"),api("/api/evaluations/"+eid)]);
    if(mode==="reports"){
      target.replaceChildren(insightSummary(ins));
      if(!ev.artifacts.length)target.append(node("p","Sin artefactos de motor recuperados."));
      for(const art of ev.artifacts)target.append(downloadLink(eid,art));
      target.append(node("p","Estos archivos son evidencia técnica. No constituyen informes SAE aprobados.","helper"));
      return;
    }
    const sum=el("finding-summary");
    target.replaceChildren();
    if(!ins.semgrep){
      sum.textContent="Semgrep no produjo un artefacto para esta evaluación. No se pueden interpretar ausencias.";
      emptyRow(target,4,"Sin evidencia Semgrep.");
      return;
    }
    sum.textContent="Semgrep registró "+ins.semgrep.count+" resultados. Se muestran "+ins.semgrep.shown+
      ". Estado: "+labelState(ins.state)+". Esta información no está validada como riesgo.";
    if(!ins.semgrep.findings.length){emptyRow(target,4,"El artefacto Semgrep no contiene resultados SARIF.");return;}
    for(const finding of ins.semgrep.findings){
      const tr=node("tr");
      addField(tr,"td",finding.rule);
      addField(tr,"td",finding.level);
      addField(tr,"td",finding.path+(finding.line?":"+finding.line:""));
      addField(tr,"td",finding.message);
      target.append(tr);
    }
  }catch(e){if(mode==="findings")emptyRow(target,4,"Error al recuperar evidencia: "+e.message);else target.textContent="Error: "+e.message;}
}
el("finding-evaluation").addEventListener("change",e=>evidence(e.target.value,"findings"));
el("reports-evaluation").addEventListener("change",e=>evidence(e.target.value,"reports"));
refresh();
setInterval(()=>{if(!document.hidden)refresh();},12000);
