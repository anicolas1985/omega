"use strict";
// Pantalla Arquitectura de un repositorio: diagramas de una evaluación y arquitectura validada por SAE.
const archKinds={service:"Servicio",api:"API",database:"Base de datos",external:"Sistema externo",network:"Red",
  control:"Control",identity:"Identidad",data:"Dato",boundary:"Límite de confianza"};
const archEdges={consume:"consume",expone:"expone",almacena:"almacena",protege:"protege",conecta:"conecta"};
const archStates={detectado:"Detectado",inferido:"Inferido",validado:"Validado",no_determinado:"No determinado"};
const archDiagrams=[["dg-arquitectura","Arquitectura de la aplicación"],["dg-datos","Flujo de datos"],
  ["dg-dependencias","Grafo de dependencias"],["dg-endpoints","Mapa de endpoints"]];
let archRepo="",archView=null,archDraft=null,archDirty=false,archTab="diagramas",archDiagram="dg-arquitectura",archSeq=0;
const archPerm={edit:false,validate:false};
function setArchitecturePermissions(p){archPerm.edit=p.includes("arquitectura");archPerm.validate=p.includes("aprobar");}
const archId=prefix=>prefix+[...crypto.getRandomValues(new Uint8Array(8))].map(b=>b.toString(16).padStart(2,"0")).join("");
function archButton(text,handler,{disabled=false,reason="",primary=false}={}){
  const b=node("button",text);b.type="button";if(primary)b.className="primary";
  b.disabled=disabled;if(disabled&&reason)b.title=reason;
  b.onclick=async()=>{b.disabled=true;try{await handler();}catch(e){error(e,b);}finally{b.disabled=disabled;}};
  return b;
}
function archReason(){return archPerm.edit?"":"Necesitás el rol analista para editar la arquitectura.";}
function archChip(estado,vigente=true){
  const c=node("span",archStates[estado]||estado);c.className="chip estado-"+estado;
  if(!vigente){c.textContent+=" · no redetectado";c.classList.add("no-vigente");}
  return c;
}

let archRoute="";
let archOrigen="";
async function openArchitecture(force=false){
  const [,repo,eid,origen]=location.hash.slice(1).split("/");
  if(!/^cat-[a-f0-9]{20}$/.test(repo||"")){location.hash="historial";return;}
  if(!force&&location.hash===archRoute)return;
  if(!force&&archDirty){
    if(!await confirmar("Hay cambios sin guardar en la arquitectura. ¿Descartarlos?","Descartar cambios",true)){history.replaceState(null,"",archRoute);return;}
    archDirty=false;
  }
  archRoute=location.hash;
  const seq=++archSeq;archRepo=repo;archOrigen=/^ev-[a-f0-9]{20}$/.test(origen||"")?origen:"";
  el("arch-title").textContent="Arquitectura";el("arch-context").textContent="Cargando…";
  const query=eid?"?evaluation="+encodeURIComponent(eid):"";
  const view=await api("/api/v3/repositories/"+repo+"/architecture"+query);
  if(seq!==archSeq)return;
  archView=view;archDraft=structuredClone({nodes:view.arquitectura.nodes,edges:view.arquitectura.edges});archDirty=false;
  drawArchitectureHead();selectArchTab(archTab);
  drawValidated();
  await drawDiagrams(seq);
}
function drawArchitectureHead(){
  const v=archView,r=v.repositorio;
  el("arch-title").textContent="Arquitectura · "+r.repository;
  const ctx=[r.product,r.component,v.rama_productiva?"rama productiva "+v.rama_productiva:"sin rama productiva declarada"];
  el("arch-context").textContent=ctx.join(" · ");
  const select=el("arch-evaluation");
  select.replaceChildren(...v.evaluaciones.map(x=>new Option(localTime(x.created)+" · "+(x.branch||"sin rama")+" · "+(states[x.state]||x.state),x.id)));
  select.disabled=!v.evaluaciones.length;
  if(v.evaluacion)select.value=v.evaluacion.id;
  const links=el("arch-links");links.replaceChildren();
  if(v.evaluacion)links.append(link("Abrir informe técnico",report(v.evaluacion.id)),link("Ver evaluación","#live/"+v.evaluacion.id));
  const back=el("arch-back");
  if(archOrigen){back.textContent="← Evaluación";back.href="#live/"+archOrigen;}
  else{back.textContent="← Evaluaciones";back.href="#historial";}
}
el("arch-evaluation").onchange=e=>{location.hash="arquitectura/"+archRepo+"/"+e.target.value+(archOrigen?"/"+archOrigen:"");};

function selectArchTab(name){
  archTab=name;
  for(const b of el("arch-tabs").querySelectorAll("button"))tabMark(b,b.dataset.tab===name);
  for(const p of el("arquitectura").querySelectorAll(":scope > [data-panel]")){p.hidden=p.dataset.panel!==name;p.setAttribute("role","tabpanel");}
}
tabList(el("arch-tabs"));
for(const b of el("arch-tabs").querySelectorAll("button"))b.onclick=()=>selectArchTab(b.dataset.tab);

// ---------------------------------------------------------------------------------------------- diagramas
function selectDiagram(id){
  archDiagram=id;
  for(const b of el("arch-diagram-tabs").querySelectorAll("button"))tabMark(b,b.dataset.tab===id);
  for(const s of el("arch-diagrams").querySelectorAll(":scope > .sub-seccion"))s.hidden=s.id!==id;
}
tabList(el("arch-diagram-tabs"));
for(const [id,title] of archDiagrams){
  const b=node("button",title);b.type="button";b.dataset.tab=id;tabMark(b,false);b.onclick=()=>selectDiagram(id);el("arch-diagram-tabs").append(b);
}
async function drawDiagrams(seq){
  const box=el("arch-diagrams");
  if(!archView.evaluacion){
    box.replaceChildren(node("p","Este repositorio todavía no tiene una evaluación con evidencia. Analizalo para ver sus diagramas."));
    el("arch-diagram-tabs").hidden=true;return;
  }
  el("arch-diagram-tabs").hidden=false;
  box.replaceChildren(node("p","Armando los diagramas…"));
  const response=await fetch("/api/v3/repositories/"+archRepo+"/diagrams?evaluation="+encodeURIComponent(archView.evaluacion.id),{cache:"no-store"});
  if(seq!==archSeq)return;
  if(!response.ok){box.replaceChildren(node("p",(await response.json()).error||"No se pudieron armar los diagramas."));return;}
  const doc=new DOMParser().parseFromString("<div>"+await response.text()+"</div>","text/html");
  box.replaceChildren(...doc.body.firstElementChild.childNodes);
  selectDiagram(archDiagram);
}
// Los enlaces internos del informe (#parte-…, #dato-…) se resuelven dentro del contenedor, sin tocar la navegación.
el("arch-diagrams").addEventListener("click",e=>{
  const a=e.target.closest("a[href^='#']");if(!a)return;
  e.preventDefault();
  const target=el("arch-diagrams").querySelector("[id='"+CSS.escape(decodeURIComponent(a.getAttribute("href").slice(1)))+"']");
  if(!target)return;
  const section=target.closest(".sub-seccion");if(section)selectDiagram(section.id);
  for(let d=target.closest("details");d;d=d.parentElement.closest("details"))d.open=true;
  target.scrollIntoView({behavior:"smooth",block:"start"});
});

// ---------------------------------------------------------------------------------------------- arquitectura validada
function drawValidated(){
  drawPending();drawCanvas();drawElements();drawEditor();
  const a=archView.arquitectura;
  el("arch-revision").textContent=a.revision?"Revisión "+a.revision+" · "+localTime(a.created)+" · huella "+String(a.sha256).slice(0,12):"Sin revisiones guardadas";
  el("arch-dirty").hidden=!archDirty;
  el("arch-save").disabled=el("arch-discard").disabled=!archDirty;
}
function drawPending(){
  const box=el("arch-pending"),c=archView.cambios_detectados;box.replaceChildren();
  const total=c?c.agregados+c.actualizados+c.no_redetectados:0;
  box.hidden=!archView.evaluacion;
  if(!archView.evaluacion)return;
  box.append(node("h2","Cambios detectados en la evaluación del "+localTime(archView.evaluacion.created)));
  if(!total){box.append(node("p","La arquitectura ya incluye todo lo que detectó esta evaluación."));return;}
  box.append(node("p",[c.agregados+" elementos nuevos",c.actualizados+" con evidencia nueva",c.no_redetectados+" que ya no aparecen"].join(" · ")));
  for(const [key,title] of [["agregados","Nuevos"],["actualizados","Con evidencia nueva"],["no_redetectados","Ya no aparecen (quedan marcados, no se borran)"]]){
    if(!c.nombres[key].length)continue;
    const d=node("details","");d.append(node("summary",title+" ("+c.nombres[key].length+")"));
    const ul=node("ul","");for(const n of c.nombres[key])ul.append(node("li",n));d.append(ul);box.append(d);
  }
  box.append(node("p","La reconciliación agrega lo detectado y nunca borra ni modifica lo que cargó SAE."));
  const reason=archDirty?"Guardá o descartá tus cambios antes de reconciliar.":archReason();
  box.append(archButton("Reconciliar con esta evaluación",async()=>{
    await post("/api/architectures/"+archRepo+"/reconcile",{evaluation_id:archView.evaluacion.id,revision:archView.arquitectura.revision});
    await openArchitecture(true);archNotice("Arquitectura reconciliada: se guardó una revisión nueva.");
  },{disabled:Boolean(reason),reason,primary:true}));
  if(reason)box.append(node("p",reason));
}
const SVG="http://www.w3.org/2000/svg";
function svg(tag,attrs={}){const e=document.createElementNS(SVG,tag);for(const [k,v] of Object.entries(attrs))e.setAttribute(k,v);return e;}
function drawCanvas(){
  const box=el("arch-canvas");box.replaceChildren();
  if(!archDraft.nodes.length){box.append(node("p","Todavía no hay elementos. Reconciliá con una evaluación o agregá el primero con Editar."));return;}
  // El lienzo se ajusta a los elementos para que no queden chicos en una esquina.
  const xs=archDraft.nodes.map(n=>n.x),ys=archDraft.nodes.map(n=>n.y);
  const x0=Math.max(0,Math.min(...xs)-90),y0=Math.max(0,Math.min(...ys)-50);
  const w=Math.max(420,Math.max(...xs)+90-x0),h=Math.max(200,Math.max(...ys)+50-y0);
  const g=svg("svg",{viewBox:[x0,y0,w,h].join(" "),role:"img","aria-label":"Diagrama de arquitectura validada"});
  // Escala entre 0,9x (legible en móvil, con scroll del contenedor) y 1,5x (no se agranda sin límite con pocos nodos).
  g.style.minWidth=Math.round(w*.9)+"px";g.style.maxWidth=Math.round(w*1.5)+"px";
  const byId=Object.fromEntries(archDraft.nodes.map(n=>[n.id,n]));
  for(const e of archDraft.edges){
    const a=byId[e.source],b=byId[e.target];if(!a||!b)continue;
    g.append(svg("line",{x1:a.x,y1:a.y,x2:b.x,y2:b.y,class:"arista estado-"+e.estado,"marker-end":"url(#flecha)"}));
    const t=svg("text",{x:(a.x+b.x)/2,y:(a.y+b.y)/2-6,class:"arista-texto","text-anchor":"middle"});t.textContent=archEdges[e.kind];g.append(t);
  }
  const defs=svg("defs"),m=svg("marker",{id:"flecha",viewBox:"0 0 10 10",refX:"28",refY:"5",markerWidth:"7",markerHeight:"7",orient:"auto-start-reverse"});
  m.append(svg("path",{d:"M0,0L10,5L0,10z",class:"flecha"}));defs.append(m);g.prepend(defs);
  for(const n of archDraft.nodes){
    const grp=svg("g",{class:"nodo-arq estado-"+n.estado+(n.vigente===false?" no-vigente":""),tabindex:"0"});
    grp.append(svg("rect",{x:n.x-84,y:n.y-24,width:168,height:48,rx:8}));
    const t1=svg("text",{x:n.x,y:n.y-4,"text-anchor":"middle",class:"nodo-nombre"});t1.textContent=n.name.length>22?n.name.slice(0,21)+"…":n.name;
    const t2=svg("text",{x:n.x,y:n.y+13,"text-anchor":"middle",class:"nodo-tipo"});t2.textContent=archKinds[n.kind];
    const title=svg("title");title.textContent=n.name+(n.zone?" · zona "+n.zone:"")+(n.note?" · "+n.note:"");
    grp.append(title,t1,t2);
    if(archPerm.edit)grp.onclick=()=>editNode(n.id);
    g.append(grp);
  }
  box.append(g);
}
function evidenceLinks(ids){
  const span=node("span","");
  for(const id of ids||[]){if(span.childNodes.length)span.append(" ");span.append(id.startsWith("ev-")?link(id.slice(0,9)+"…","#live/"+id):node("code",id.slice(0,10)));}
  if(!span.childNodes.length)span.textContent="—";
  return span;
}
function archTable(headers,rows){
  const t=node("table",""),head=node("tr","");
  for(const h of headers)head.append(node("th",h));
  const thead=node("thead","");thead.append(head);t.append(thead);
  const body=node("tbody","");
  for(const r of rows){const tr=node("tr","");for(const c of r){const td=node("td","");td.append(c instanceof Node?c:String(c));tr.append(td);}body.append(tr);}
  t.append(body);const wrap=node("div","");wrap.className="tabla-scroll";wrap.append(t);return wrap;
}
function drawElements(){
  const counts={};for(const n of archDraft.nodes)counts[n.estado]=(counts[n.estado]||0)+1;
  el("arch-summary").replaceChildren(...Object.keys(archStates).map(k=>{const c=archChip(k);c.textContent+=" · "+(counts[k]||0);return c;}));
  const names=Object.fromEntries(archDraft.nodes.map(n=>[n.id,n.name]));
  const actions=(fn,id)=>{const s=node("span","");s.className="row";
    s.append(archButton("Editar",()=>fn(id),{disabled:!archPerm.edit,reason:archReason()}));return s;};
  const nameCell=n=>{const s=node("span","");s.append(node("b",n.name),node("span",[archKinds[n.kind],n.zone?"zona "+n.zone:""].filter(Boolean).join(" · ")));s.lastChild.className="sub";return s;};
  const stateCell=n=>{const s=node("span","");s.append(archChip(n.estado,n.vigente!==false),node("span",n.origin==="motor"?"Cargado por OMEGA":"Cargado por SAE"));s.lastChild.className="sub";return s;};
  el("arch-nodes").replaceChildren(archDraft.nodes.length?archTable(["Elemento","Estado","Evidencia",""],
    archDraft.nodes.map(n=>[nameCell(n),stateCell(n),evidenceLinks(n.evidence),actions(editNode,n.id)])):node("p","Sin elementos."));
  el("arch-edges").replaceChildren(archDraft.edges.length?archTable(["Origen","Relación","Destino","Estado",""],
    archDraft.edges.map(e=>[names[e.source]||"—",archEdges[e.kind],names[e.target]||"—",archChip(e.estado),actions(editEdge,e.id)])):node("p","Sin relaciones."));
}

// ---------------------------------------------------------------------------------------------- edición
function stateOptions(select,current){
  const allowed=["inferido","no_determinado",...(archPerm.validate||current==="validado"?["validado"]:[]),...(current==="detectado"?["detectado"]:[])];
  select.replaceChildren(...allowed.map(k=>new Option(archStates[k],k)));select.value=allowed.includes(current)?current:"no_determinado";
}
function fillSelect(id,entries){el(id).replaceChildren(...entries.map(([v,t])=>new Option(t,v)));}
function drawEditor(){
  const panel=el("arch-editor");
  el("arch-edit").disabled=!archPerm.edit;el("arch-edit").title=archReason();
  el("arch-edit-reason").textContent=archReason();el("arch-edit-reason").hidden=archPerm.edit;
  fillSelect("arch-node-kind",Object.entries(archKinds));
  fillSelect("arch-edge-kind",Object.entries(archEdges));
  const nodes=archDraft.nodes.map(n=>[n.id,n.name]);fillSelect("arch-edge-source",nodes);fillSelect("arch-edge-target",nodes);
  el("arch-edge-form").hidden=archDraft.nodes.length<2;
  if(!panel.dataset.node)resetNodeForm();
  if(!panel.dataset.edge)resetEdgeForm();
  el("arch-validate-help").hidden=archPerm.validate;
}
function resetNodeForm(){
  const f=el("arch-node-form");f.reset();delete el("arch-editor").dataset.node;
  stateOptions(el("arch-node-state"),"no_determinado");el("arch-node-submit").textContent="Agregar elemento";el("arch-node-remove").hidden=true;
}
function resetEdgeForm(){
  const f=el("arch-edge-form");f.reset();delete el("arch-editor").dataset.edge;
  stateOptions(el("arch-edge-state"),"no_determinado");el("arch-edge-submit").textContent="Agregar relación";el("arch-edge-remove").hidden=true;
}
function openEditor(){el("arch-editor").hidden=false;selectArchTab("validada");el("arch-editor").scrollIntoView({block:"nearest"});}
el("arch-edit").onclick=()=>{resetNodeForm();resetEdgeForm();openEditor();el("arch-node-name").focus();};
el("arch-editor-close").onclick=()=>{el("arch-editor").hidden=true;};
function editNode(id){
  const n=archDraft.nodes.find(x=>x.id===id);if(!n)return;
  resetNodeForm();el("arch-editor").dataset.node=id;
  el("arch-node-name").value=n.name;el("arch-node-kind").value=n.kind;el("arch-node-zone").value=n.zone||"";el("arch-node-note").value=n.note||"";
  stateOptions(el("arch-node-state"),n.estado);
  el("arch-node-submit").textContent="Aplicar cambios";el("arch-node-remove").hidden=false;
  openEditor();el("arch-node-name").focus();
}
function editEdge(id){
  const e=archDraft.edges.find(x=>x.id===id);if(!e)return;
  resetEdgeForm();el("arch-editor").dataset.edge=id;
  el("arch-edge-source").value=e.source;el("arch-edge-target").value=e.target;el("arch-edge-kind").value=e.kind;el("arch-edge-note").value=e.note||"";
  stateOptions(el("arch-edge-state"),e.estado);
  el("arch-edge-submit").textContent="Aplicar cambios";el("arch-edge-remove").hidden=false;
  openEditor();
}
function freeSpot(){
  const taken=new Set(archDraft.nodes.map(n=>Math.round(n.x)+","+Math.round(n.y)));
  for(let i=0;i<25;i++){const x=110+175*(i%5),y=80+110*Math.floor(i/5);if(!taken.has(x+","+y))return [x,y];}
  return [480,280];
}
function changed(){archDirty=true;drawValidated();}
el("arch-node-form").onsubmit=e=>{
  e.preventDefault();
  const id=el("arch-editor").dataset.node,base=id?archDraft.nodes.find(n=>n.id===id):null;
  const values={name:el("arch-node-name").value.trim(),kind:el("arch-node-kind").value,zone:el("arch-node-zone").value.trim(),
    note:el("arch-node-note").value.trim(),estado:el("arch-node-state").value};
  if(base)Object.assign(base,values);
  else{const [x,y]=freeSpot();archDraft.nodes.push({id:archId("n-"),x,y,origin:"sae",evidence:[],vigente:true,...values});}
  resetNodeForm();changed();
};
el("arch-node-remove").onclick=async()=>{
  const id=el("arch-editor").dataset.node;if(!id)return;
  const n=archDraft.nodes.find(x=>x.id===id),linked=archDraft.edges.filter(e=>e.source===id||e.target===id).length;
  if(!await confirmar("¿Quitar «"+n.name+"»"+(linked?" y sus "+linked+" relaciones":"")+"? El cambio queda en una revisión nueva al guardar.","Quitar elemento",true))return;
  archDraft.nodes=archDraft.nodes.filter(x=>x.id!==id);archDraft.edges=archDraft.edges.filter(e=>e.source!==id&&e.target!==id);
  resetNodeForm();changed();
};
el("arch-edge-form").onsubmit=e=>{
  e.preventDefault();
  const id=el("arch-editor").dataset.edge,base=id?archDraft.edges.find(x=>x.id===id):null;
  const values={source:el("arch-edge-source").value,target:el("arch-edge-target").value,kind:el("arch-edge-kind").value,
    note:el("arch-edge-note").value.trim(),estado:el("arch-edge-state").value};
  if(values.source===values.target){error(Error("Elegí dos elementos distintos."),el("arch-edge-submit"));return;}
  if(base)Object.assign(base,values);
  else archDraft.edges.push({id:archId("e-"),origin:"sae",evidence:[],zone:"",vigente:true,...values});
  resetEdgeForm();changed();
};
el("arch-edge-remove").onclick=()=>{
  const id=el("arch-editor").dataset.edge;if(!id)return;
  archDraft.edges=archDraft.edges.filter(x=>x.id!==id);resetEdgeForm();changed();
};
el("arch-discard").onclick=async()=>{
  if(!await confirmar("¿Descartar los cambios sin guardar?","Descartar cambios",true))return;
  archDraft=structuredClone({nodes:archView.arquitectura.nodes,edges:archView.arquitectura.edges});archDirty=false;
  resetNodeForm();resetEdgeForm();drawValidated();
};
el("arch-save").onclick=async()=>{
  const button=el("arch-save");button.disabled=true;
  try{
    await post("/api/architectures/"+archRepo,{revision:archView.arquitectura.revision,...archDraft});
    archDirty=false;await openArchitecture(true);archNotice("Se guardó una revisión nueva de la arquitectura.");
  }catch(e){
    if(/modificado/.test(e.message))e=Error("Otra persona guardó una revisión mientras editabas. Tus cambios siguen acá: copiá lo que necesites y recargá para ver su versión.");
    error(e,button);button.disabled=false;
  }
};
el("arch-reload").onclick=async()=>{if(archDirty&&!await confirmar("¿Descartar los cambios sin guardar y recargar?","Descartar y recargar",true))return;archDirty=false;openArchitecture(true).catch(error);};
function archNotice(text){const o=el("arch-status");o.textContent=text;setTimeout(()=>{if(o.textContent===text)o.textContent="";},6000);}
window.addEventListener("beforeunload",e=>{if(archDirty){e.preventDefault();e.returnValue="";}});
