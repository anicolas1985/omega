"use strict";
// Toda la interfaz se alimenta del Core v2. No se inyecta HTML procedente de repositorios.
const el = id => document.getElementById(id);
const safeState = {queued:"En cola",running:"En ejecución",cancelling:"Cancelando",cancelled:"Cancelada",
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
    const opt=node("option",item.name+" ("+item.id.slice(0,11)+")");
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
  el("metric-complete").textContent=r.complete_enabled;
  el("metric-engines").textContent=r.engine_count;
  el("metric-complete-label").textContent="FINALIZADAS CON "+r.engine_count+" ARTEFACTOS";
  el("metric-complete-detail").textContent=(r.engines||[]).join(" + ");
  document.querySelector(".sidebar-pill").textContent=r.engine_count+" motores integrados";
  el("sca-status").textContent=(r.engines||[]).includes("trivy")?"Integrado · offline":"Pendiente de snapshot";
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
    const [r,stats,catalog,version] = await Promise.all([
      api("/api/evaluations"),api("/api/dashboard"),api("/api/catalog"),api("/api/version")]);
    catalogNodes=catalog.nodes||[];
    const release=String(version.release||"unknown").slice(0,12);
    el("release-label").textContent="Build "+release;
    el("release-footer").textContent=release;
    renderCatalogSelectors();
    renderCatalog();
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
async function detail(eid) {
  try {
    const [ev,ins]=await Promise.all([api("/api/evaluations/"+eid),api("/api/evaluations/"+eid+"/insights")]);
    go("evaluaciones"); el("detail").classList.remove("hidden");
    const box=el("detail-body");box.replaceChildren();
    box.append(node("p",ev.id+" · "+labelState(ev.state)+" · "+when(ev.created),"meta"));
    if(ev.note) box.append(node("p","Observación técnica: "+ev.note));
    box.append(insightSummary(ins));
    box.append(node("h3","Estados por motor y etapa"));
    const tasks = ev.tasks || [];
    if(!tasks.length)box.append(node("p","Sin tareas registradas para esta evaluación.","helper"));
    for(const task of tasks){
      const row=node("div","","activity-row");
      const name=node("div");
      name.append(node("strong",task.motor+" · "+task.stage));
      name.append(node("small","Inicio: "+when(task.started)+" · Fin: "+when(task.finished)));
      if(task.detail)name.append(node("small",task.detail));
      row.append(name,badge(task.state));
      box.append(row);
    }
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
      body:JSON.stringify({input_id,priority:el("priority").value,
        repository_id:el("evaluation-repository").value||null})});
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
    const [ins,ev,normalized]=await Promise.all([
      api("/api/evaluations/"+eid+"/insights"),
      api("/api/evaluations/"+eid),
      api("/api/evaluations/"+eid+"/normalized")]);
    if(mode==="reports"){
      target.replaceChildren(insightSummary(ins));
      if(!ev.artifacts.length)target.append(node("p","Sin artefactos de motor recuperados."));
      for(const art of ev.artifacts)target.append(downloadLink(eid,art));
      target.append(node("h3","Informes de trabajo (sin aprobación)"));
      for(const [kind,label] of [
        ["ejecutivo","Informe Ejecutivo"],["tecnico","Evaluación Técnica"],
        ["remediacion","Plan de Remediación"]]) {
        const a=node("a",label+" · HTML imprimible","artifact-link");
        a.href="/api/evaluations/"+eid+"/reports/"+kind;
        a.target="_blank";a.rel="noopener noreferrer";target.append(a);
        const json=node("a",label+" · JSON","artifact-link");
        json.href="/api/evaluations/"+eid+"/reports/"+kind+"?format=json";
        json.download=eid+"-"+kind+".json";target.append(json);
      }
      target.append(node("p","Documentos de trabajo, sin firma SAE ni publicación inmutable. El informe parcial no cierra hallazgos previos.","helper"));
      return;
    }
    const sum=el("finding-summary");
    target.replaceChildren();
    sum.textContent="Hallazgos únicos normalizados: "+normalized.findings_count+
      " · Estado: "+normalized.status+
      " · Prioridad de negocio: pendiente de contexto SAE. Motores sin evidencia: "+
      (normalized.not_evaluated.join(", ")||"ninguno")+".";
    if(!normalized.findings.length){emptyRow(target,4,"Sin hallazgos únicos en los artefactos disponibles. No prueba ausencia de riesgo.");return;}
    for(const finding of normalized.findings.slice(0,300)){
      const tr=node("tr");
      addField(tr,"td",finding.rule+" · "+finding.id.slice(0,8));
      addField(tr,"td",finding.severity+" (prioridad pendiente)");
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
    const rect=svg("rect",{x:n.x-70,y:n.y-28,width:140,height:56,rx:9,
      fill:n.kind==="control"?"#2c4555":"#2a2b64",stroke:"#a69cff","stroke-width":1.5});
    const title=svg("text",{x:n.x,y:n.y-1,"text-anchor":"middle",fill:"#fafbff",
      "font-size":13,"font-weight":"600"});
    title.textContent=n.name.length>21?n.name.slice(0,19)+"…":n.name;
    const caption=svg("text",{x:n.x,y:n.y+17,"text-anchor":"middle",fill:"#b4bed8","font-size":10});
    caption.textContent=n.kind+" · sin validar";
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
    row.append(node("span",n.name+" ("+n.kind+", manual, sin validar)"));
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
    architectureDoc=await api("/api/architectures/"+repo);
    architectureDirty=false;
    el("architecture-workspace").classList.remove("hidden");
    diagramStatus("Versión guardada; sin validación SAE");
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
