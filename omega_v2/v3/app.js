"use strict";
const el=id=>document.getElementById(id);
const node=(tag,value)=>{const e=document.createElement(tag);e.textContent=value;return e;};
const link=(label,url)=>{const a=node("a",label);a.href=url;return a;};
const states={queued:"En cola",running:"En ejecución",succeeded:"Finalizada",partial:"Parcial",failed:"Fallida",cancelled:"Cancelada",blocked:"Bloqueada",timed_out:"Tiempo agotado",cancelling:"Cancelando"};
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
async function selectReport(){
  const seq=++generation;
  const id=el("reference").value;
  summary="";el("metrics").replaceChildren();el("findings").replaceChildren();el("copy").disabled=true;
  if(!id){el("scope").textContent="Todavía no hay evaluaciones con resultados. Cargá un componente para empezar.";return;}
  const ev=runs.find(e=>e.id===id);
  el("scope").textContent=label(ev)+" · "+states[ev.state]+" · Despliegue productivo sin confirmar";
  const d=await api("/api/evaluations/"+id+"/normalized");
  if(seq!==generation)return;
  const counts=[["Hallazgos",d.findings_count],["Críticos",d.findings.filter(f=>f.severity==="critica").length],["Altos",d.findings.filter(f=>f.severity==="alta").length]];
  for(const [name,value] of counts){const box=node("div","");box.className="tarjeta compacta";box.append(node("span",name),node("h2",value));el("metrics").append(box);}
  summary=[el("scope").textContent,counts.map(([k,v])=>k+" "+v).join(" · "),d.risk_reason].join("\n");
  for(const f of d.findings.slice(0,5)){const detail=node("details","");const title=f.priority+" · "+f.rule;detail.append(node("summary",title),node("p",f.message),node("p",[f.engine,f.path,f.line].filter(Boolean).join(" · ")),node("p",f.remediation||"La herramienta no informó una solución específica."));el("findings").append(detail);summary+="\n"+title+" · "+f.path;}
  if(!d.findings.length)el("findings").append(node("p","Sin hallazgos en la evidencia disponible."));
  el("findings").append(link("Abrir informe técnico",report(id)));el("copy").disabled=false;
}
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
  setOptions("repo",[["Sin asociar",""],...options("repository")]);
  setOptions("branch-repo",options("repository"));setOptions("member-component",options("component"));parents();branchValue();
  const groups=catalogData.collections;
  el("group-names").replaceChildren(...groups.map(g=>new Option(g.name,g.name)));
  setOptions("view-scope",[["Todos los productos",""],...options("product").map(([name,id])=>["Producto · "+name,id]),...groups.map(g=>["Colección · "+g.name,g.id]),["Una evaluación","evaluation"]]);
}
async function overview(){
  const scope=el("view-scope").value;
  el("latest-scan").hidden=Boolean(scope);
  if(!scope)latestScan().catch(err=>{el("latest-scan").textContent="No se pudo cargar el último análisis: "+err.message;});
  el("run-picker").hidden=scope!=="evaluation";
  el("dash-panels").hidden=scope==="evaluation";
  el("findings-scope").textContent=el("view-scope").selectedOptions[0]?.text||"";
  if(scope==="evaluation"){el("portfolio-inventory").textContent="Elegí un producto o colección para consultar su cobertura.";return selectReport();}
  const seq=++generation;
  summary="";el("copy").disabled=true;el("metrics").replaceChildren();el("findings").replaceChildren();el("portfolio-inventory").replaceChildren();
  el("scope").textContent="Consultando evidencia…";
  const d=await api("/api/v3/overview?scope="+encodeURIComponent(scope)+"&days="+el("period").value);
  if(seq!==generation)return;
  const repos=d.repositories,covered=repos.filter(r=>Object.keys(r.evidence).length);
  const scopeName=el("view-scope").selectedOptions[0].text;
  const note="Última evidencia por motor en la rama productiva declarada. El despliegue efectivo está sin confirmar.";
  el("scope").textContent=note;
  paintPortfolio(d,scope);
  const componentCount=new Set(covered.map(r=>r.component_id)).size;
  const stats=[["Hallazgos críticos",covered.length?d.critical:"—"],["Hallazgos altos",covered.length?d.high:"—"],["Componentes evaluados",componentCount+" / "+d.components_total],["Repositorios cubiertos",covered.length+" / "+repos.length]];
  for(const [k,v] of stats){const box=node("div","");box.className="tarjeta compacta";box.append(node("span",k),node("h2",v));el("metrics").append(box);}
  summary=[scopeName,note,...stats.map(([k,v])=>k+" · "+v)].join("\n");el("copy").disabled=false;
  const byId=new Map(repos.map(r=>[r.id,r]));
  for(const f of d.top){
    const r=byId.get(f.repo),title=[f.priority,r.product,r.component,f.rule].join(" · "),box=node("details","");
    const signal=f.en_kev?"Explotación conocida (KEV)":f.epss!=null?"EPSS "+(100*f.epss).toFixed(1)+" %":"Sin dato de explotabilidad";
    box.append(node("summary",title),node("p",f.message),node("p",[r.name,r.branch,f.path,f.line,f.engine,f.date].filter(Boolean).join(" · ")),node("p",signal),node("p",f.remediation||"La herramienta no informó una remediación."),link("Abrir evidencia e informe técnico",report(f.run)));
    el("findings").append(box);summary+="\n"+title+" · "+signal;
  }
  if(!d.top.length)el("findings").append(node("p",covered.length?"Sin hallazgos en la evidencia recuperada.":"Todavía no hay evidencia para este alcance. Configurá la rama productiva y analizá el repositorio."));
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
    try{await save(new FormData(e.target));await loadCatalog();await overview();el("catalog-status").textContent="Cambios guardados.";}
    catch(err){el("catalog-status").textContent=err.message;}finally{btn.disabled=false;}};
}
saveForm("node-form",d=>post("/api/catalog",{kind:el("node-kind").value,name:d.get("name"),parent_id:el("node-kind").value==="institution"?null:el("node-parent").value}));
saveForm("collection-form",d=>post("/api/catalog/collections",{name:d.get("name"),component:el("member-component").value,repositories:d.get("repos").split(/\r?\n/).map(x=>x.trim()).filter(Boolean)}));
saveForm("branch-form",()=>post("/api/v3/production-branch",{repo:el("branch-repo").value,branch:el("production").value.trim()}));
async function refresh(){
  runs=(await api("/api/evaluations")).evaluations;
  const selected=el("reference").value;el("reference").replaceChildren();el("history").replaceChildren();
  for(const e of runs){const row=node("p",label(e)+" · "+(states[e.state]||e.state)+" · ");
    if(["succeeded","partial"].includes(e.state)){el("reference").add(new Option(label(e),e.id));const html=link("Descargar HTML",report(e.id)+"&download=1");html.download=e.id+".html";row.append(link("Informe técnico",report(e.id)),document.createTextNode(" · "),html,document.createTextNode(" · "),link("PDF",report(e.id).replace("format=v3","format=pdf")));}
    else if(["running","queued","cancelling"].includes(e.state)){const b=node("button","Seguir en vivo");b.onclick=()=>monitor(e.id,false);row.append(b);}
    el("history").append(row);}
  if(!runs.length)el("history").textContent="Sin ejecuciones registradas.";
  if([...el("reference").options].some(o=>o.value===selected))el("reference").value=selected;
  await overview();
}
let latestRequest=0;
async function latestScan(){
  const seq=++latestRequest,box=el("latest-scan"),run=runs.find(r=>["succeeded","partial"].includes(r.state));
  box.replaceChildren(node("h2","Último análisis finalizado"));
  if(!run){box.append(node("p",runs.length?"Última ejecución: "+label(runs[0])+" · "+(states[runs[0].state]||runs[0].state):"Todavía no se registraron evaluaciones."),link("Ver evaluaciones","#historial"));return;}
  const d=await api("/api/evaluations/"+run.id+"/normalized");
  if(seq!==latestRequest)return;
  const header=node("div","");header.className="card-head";
  header.append(node("h2","Último análisis finalizado"),link("Abrir informe técnico →",report(run.id)));
  box.replaceChildren(header,node("strong",label(run)),node("p",[states[run.state],d.engines.length+" motores con evidencia",d.findings_count+" hallazgos"].join(" · ")));
  const top=d.findings[0];if(top)box.append(node("p","Primero a atender: "+top.priority+" · "+top.rule+" · "+top.path));
  if(!run.repository_id)box.append(node("small","Escaneo único sin asociación al catálogo. La cobertura productiva se calcula por separado."));
}
const origins=[...document.querySelectorAll("input[name=origen]")];
const providerValue=()=>origins.find(box=>box.checked)?.value||"";
let canScan=false,canConfigure=false,settingsReady=false,verifyTls=true;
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
  const valid=["resumen","historial","hallazgos","informes","arquitectura","controles","aprobaciones","publicaciones","live",...(canScan?["nuevo"]:[]),"ajustes"];
  const requested=location.hash==="#catalogo"?"ajustes":location.hash.slice(1);
  const view=valid.includes(requested)?requested:"resumen";
  for(const section of el("workspace").querySelectorAll(":scope > section"))section.hidden=section.id!==view;
  for(const a of document.querySelectorAll(".nav"))a.setAttribute("aria-current",a.hash==="#"+view?"page":"false");
  if(catalogData)loadArea(view).catch(error);
  if(view==="ajustes" && canConfigure)loadSettings().catch(error);
}
window.addEventListener("hashchange",showView);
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
  canScan=user.permissions.includes("evaluar");canConfigure=user.permissions.includes("ajustes");
  el("scan-nav").hidden=!canScan;el("settings-nav").hidden=false;
  el("identity").textContent=user.display_name||user.username;el("global-search").hidden=false;el("sidebar").hidden=false;el("admin-head").hidden=!canConfigure;el("new-cta").hidden=!canScan;
  showView();
  setProviders((await api("/api/v3/git-providers")).providers);
  for(const form of el("ajustes").querySelectorAll("form[id$=-settings],#service-status"))form.closest("form,.tarjeta").hidden=!canConfigure;
  el("catalog-edit").hidden=!user.permissions.includes("catalogo");
  await loadCatalog();
  await refresh();showView();
  if(location.hash==="#live" && sessionStorage.getItem("omega-live"))monitor(sessionStorage.getItem("omega-live"),false);
}

el("login").onsubmit=async e=>{e.preventDefault();try{const credentials=Object.fromEntries(new FormData(e.target));if(document.body.dataset.ssh!=="true" && credentials.username==="admin" && credentials.password==="admin"){el("ssh-help").hidden=false;return;}const user=await post("/api/session",credentials);e.target.reset();await start(user);}catch(err){error(err);}};
el("logout").onclick=async()=>{try{await post("/api/session/logout",{});location.reload();}catch(e){error(e);}};
el("reference").onchange=()=>selectReport().catch(error);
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
    el("motors").replaceChildren();for(const scan of d.checks){
      const field=node("label",scan.label),box=document.createElement("input");
      box.type="checkbox";box.value=scan.id;box.checked=true;
      field.prepend(box);field.append(node("small",scan.reason));el("motors").append(field);
    }
    el("run").disabled=!d.checks.length;
    el("plan").hidden=false;
  }catch(err){error(err);}finally{button.disabled=false;}
};
el("run").onclick=async()=>{el("run").disabled=true;try{
  const checks=[...el("motors").querySelectorAll("input:checked")].map(e=>e.value);if(!checks.length)throw Error("Elegí al menos un análisis.");
  const ev=await post("/api/evaluations",{input_id:input,priority:"normal",checks,source_name:preparedName,branch:el("branch").value.trim(),repository_id:el("repo").value||null});
  el("plan").hidden=true;monitor(ev.id,true);
}catch(err){error(err);}finally{el("run").disabled=false;}};
const phases=[["prepare","Preparar fuente"],["scan","Analizar"],["collect","Recoger evidencia"],["cleanup","Liberar recursos"]];
const motorNames={cdxgen:"cdxgen",trivy:"Trivy · SCA","trivy-fs":"Trivy · archivos",semgrep:"Semgrep"};
function drawWorkflow(e){
  const out=el("progress"),tasks=e.tasks||[],motors=e.motors||[];
  const active=tasks.filter(t=>t.state==="running");
  out.replaceChildren(node("h3",states[e.state]||e.state),node("p",active.length?active.length+" carril(es) en ejecución":"Evaluación "+e.id));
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
      track.append(step);
    }
    lane.append(track);(deps.length?dependent:independent).append(lane);
  }
  out.append(graph);
}
let watching=0;
function monitor(id,openReport){
  clearTimeout(timer);sessionStorage.setItem("omega-live",id);const watch=++watching;location.hash="live";showView();
  async function poll(){try{const e=await api("/api/evaluations/"+id);if(watch!==watching)return;
    drawWorkflow(e);
    if(!["running","queued","cancelling"].includes(e.state)){if(["succeeded","partial"].includes(e.state)&&openReport){location.assign(report(id));return;}await refresh();return;}
  }catch(err){error(err);if(!el("login").hidden)return;}if(watch===watching)timer=setTimeout(poll,3000);}
  poll();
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
  const x=i=>left+(right-left)*i/(points.length-1),y=v=>bottom-v*(bottom-top)/max;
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
  if(!points.some(p=>p.lanes))el("trend-key").append(node("p","Sin evidencia productiva en este período."));
  el("trend-data").replaceChildren(table(["Fecha",...severities.map(x=>x[1])],points.map(p=>[dateLabel(p.date),...severities.map(([k])=>p.lanes?p.counts[k]||0:"—")])));
}
function drawCoverage(covered,total){
  const c=el("cover-chart"),ctx=c.getContext("2d");ctx.clearRect(0,0,160,160);ctx.lineWidth=16;
  const arc=(portion,color)=>{ctx.strokeStyle=color;ctx.beginPath();ctx.arc(80,80,63,-Math.PI/2,-Math.PI/2+2*Math.PI*portion);ctx.stroke();};
  arc(1,"#2e3c52");if(total&&covered)arc(covered/total,"#4bd7a8");
  el("coverage-percent").textContent=total?Math.round(100*covered/total)+"%":"—";
  el("cover-label").textContent=total?covered+" con evidencia · "+(total-covered)+" pendientes":"Sin repositorios registrados";
}
function paintPortfolio(d,scope){
  const repos=d.repositories,covered=repos.filter(r=>Object.keys(r.evidence).length);
  drawTrend(d.series);drawCoverage(covered.length,repos.length);
  const alerts=d.top.slice(0,3).map(f=>{const div=node("div","");div.className="event";
    const sev=node("b",f.priority);sev.className="severity "+f.severity;
    div.append(sev,link(f.rule,report(f.run)),node("small",repos.find(r=>r.id===f.repo).name+" · "+dateLabel(f.date)));return div;});
  el("alerts").replaceChildren(...(alerts.length?alerts:[node("p",covered.length?"Sin hallazgos prioritarios.":"Sin evidencia para priorizar alertas.")]));
  const ids=new Set(repos.map(r=>r.id)),recent=runs.filter(e=>!scope||ids.has(e.repository_id)).slice(0,5);
  el("recent").replaceChildren(recent.length?table(["Repositorio","Estado","Fecha"],recent.map(e=>[
    ["succeeded","partial"].includes(e.state)?link(e.repository||e.source_name,report(e.id)):link(e.repository||e.source_name,"#historial"),
    states[e.state]||e.state,dateLabel(e.created)])):node("p","Sin evaluaciones para este alcance."));
  const products=new Map();for(const r of repos){if(!products.has(r.product))products.set(r.product,new Set());products.get(r.product).add(r.component);}
  const items=[...products].slice(0,3).map(([name,components])=>{const div=node("div","");div.className="arch-row";const list=node("ul","");for(const component of components)list.append(node("li",component));
    div.append(node("b",name),list);return div;});
  el("context").replaceChildren(...(items.length?items:[link("Registrar productos y componentes","#catalogo")]));
}
async function loadArch(){
  const id=el("arch-repo").value;
  if(!id){el("arch-data").textContent="Todavía no hay repositorios en el catálogo.";return;}
  const d=await api("/api/architectures/"+id);
  if(id!==el("arch-repo").value)return;
  const names=new Map(d.nodes.map(n=>[n.id,n.name]));
  el("arch-data").replaceChildren(d.nodes.length?table(["Nodo","Tipo","Estado"],d.nodes.map(n=>[n.name,n.kind,n.estado])):node("p","Este repositorio todavía no tiene arquitectura registrada."));
  if(d.edges.length)el("arch-data").append(table(["Origen","Relación","Destino"],d.edges.map(edge=>[names.get(edge.source),edge.kind,names.get(edge.target)])));
}
el("arch-repo").onchange=()=>loadArch().catch(error);
async function loadArea(view){
  if(view==="arquitectura"){setOptions("arch-repo",catalogData.nodes.filter(n=>n.kind==="repository").map(n=>[fullName(n.id),n.id]));return loadArch();}
  if(view==="controles"){const d=await api("/api/dashboard");el("control-list").replaceChildren(table(["Capacidad","Motores habilitados"],d.capabilities.map(c=>[c.name,c.engines.join(", ")||"Sin motor habilitado"])));}
  if(view==="informes"){const done=runs.filter(e=>["succeeded","partial"].includes(e.state));el("report-list").replaceChildren(done.length?table(["Evaluación","Fecha","Descarga"],done.map(e=>[link(e.repository||e.source_name,report(e.id)),dateLabel(e.created),link("Descargar HTML",report(e.id)+"&download=1")])):node("p","Todavía no hay evaluaciones finalizadas."));}
  if(["aprobaciones","publicaciones"].includes(view)){const published=view==="publicaciones",d=await api("/api/reports?state="+(published?"publicado":"en_revision"));
    el(published?"published-list":"review-list").replaceChildren(d.reports.length?table(["Documento","Versión","Evaluación"],d.reports.map(r=>[link(r.title,"/api/reports/"+r.id+"/html"),r.version,r.evaluation_id])):node("p",published?"Todavía no hay informes publicados.":"Sin informes pendientes de revisión."));}
}
el("period").onchange=()=>overview().catch(error);
function search(){
  const box=el("results"),q=el("search-input").value.trim().toLocaleLowerCase("es");
  box.replaceChildren();box.hidden=!q;if(!q||!catalogData)return;
  for(const n of catalogData.nodes.filter(n=>n.kind!=="institution" && fullName(n.id).toLowerCase().includes(q)).slice(0,7)){
    const btn=node("button",fullName(n.id));btn.onclick=()=>{if(n.kind==="product"){el("view-scope").value=n.id;location.hash="resumen";overview().catch(error);}
      else if(n.kind==="repository"){location.hash="arquitectura";showView();el("arch-repo").value=n.id;loadArch().catch(error);}
      else{
        el("view-scope").value=n.parent_id;location.hash="catalogo";
        overview().then(()=>{for(const box of el("portfolio-inventory").children)box.open=box.dataset.component===n.id;}).catch(error);
      }closeSearch();};box.append(btn);}
  for(const e of runs.filter(e=>(label(e)+" "+e.id).toLowerCase().includes(q)).slice(0,5)){
    const a=link(label(e),["succeeded","partial"].includes(e.state)?report(e.id):"#historial");a.onclick=closeSearch;box.append(a);}
  if(!box.childElementCount)box.append(node("p","Sin coincidencias."));
}
function closeSearch(){el("search-input").value="";el("results").hidden=true;}
el("search-input").oninput=search;
document.addEventListener("keydown",e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"&&!el("global-search").hidden){e.preventDefault();el("search-input").focus();}if(e.key==="Escape")closeSearch();});

api("/api/session").then(start).catch(e=>{if(el("login").hidden)error(e);});
