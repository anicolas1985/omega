"use strict";
const el=id=>document.getElementById(id);
const node=(tag,value)=>{const e=document.createElement(tag);e.textContent=value;return e;};
const link=(label,url)=>{const a=node("a",label);a.href=url;return a;};
const states={queued:"En cola",running:"En ejecución",succeeded:"Finalizada",partial:"Parcial",failed:"Fallida",cancelled:"Cancelada",blocked:"Bloqueada",timed_out:"Tiempo agotado",cancelling:"Cancelando"};
const label=e=>[e.product,e.component,e.repository||e.source_name||e.id,e.branch,new Date(e.created).toLocaleString("es-AR")].filter(Boolean).join(" · ");
let input=null, engines=[], runs=[], summary="", timer, generation=0;
const error=e=>{el("error").textContent=e.message;};
async function api(path,options={}){
  const response=await fetch(path,{cache:"no-store",...options});
  const result=await response.json();
  if(response.status===401){el("workspace").hidden=true;el("login").hidden=false;}
  if(!response.ok)throw Error(result.error||"Falló la consulta");
  return result;
}
const post=(url,body)=>api(url,{method:"POST",headers:{"Content-Type":"application/json","X-OMEGA-CSRF":"1"},body:JSON.stringify(body)});
const report=id=>"/api/evaluations/"+encodeURIComponent(id)+"/reports/tecnico";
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
async function refresh(){
  runs=(await api("/api/evaluations")).evaluations;
  const selected=el("reference").value;el("reference").replaceChildren();el("history").replaceChildren();
  for(const e of runs){const row=node("p",label(e)+" · "+(states[e.state]||e.state)+" · ");
    if(["succeeded","partial"].includes(e.state)){el("reference").add(new Option(label(e),e.id));const html=link("Descargar HTML",report(e.id));html.download=e.id+".html";row.append(link("Informe técnico",report(e.id)),document.createTextNode(" · "),html,document.createTextNode(" · "),link("PDF",report(e.id)+"?format=pdf"));}
    else if(["running","queued","cancelling"].includes(e.state)){const b=node("button","Seguir en vivo");b.onclick=()=>monitor(e.id,false);row.append(b);}
    el("history").append(row);}
  if(!runs.length)el("history").textContent="Sin ejecuciones registradas.";
  if([...el("reference").options].some(o=>o.value===selected))el("reference").value=selected;
  await selectReport();
}
async function start(user){
  el("login").hidden=true;el("workspace").hidden=false;el("logout").hidden=false;el("error").textContent="";
  el("nuevo").hidden=!user.permissions.includes("evaluar");
  const [v,c]=await Promise.all([api("/api/version"),api("/api/catalog")]);engines=v.engines;
  el("repo").replaceChildren(new Option("Sin asociar",""));
  for(const r of c.nodes.filter(x=>x.kind==="repository")){const comp=c.nodes.find(x=>x.id===r.parent_id),prod=c.nodes.find(x=>x.id===comp?.parent_id);el("repo").add(new Option([prod?.name,comp?.name,r.name].filter(Boolean).join(" / "),r.id));}
  await refresh();
}
if(location.port==="8085")el("ssh-help").hidden=false;
el("login").onsubmit=async e=>{e.preventDefault();try{const credentials=Object.fromEntries(new FormData(e.target));if(location.port==="8085" && credentials.username==="admin" && credentials.password==="admin"){location.assign("http://127.0.0.1:18085/v3");return;}const user=await post("/api/session",credentials);e.target.reset();await start(user);}catch(err){error(err);}};
el("logout").onclick=async()=>{try{await post("/api/session/logout",{});location.reload();}catch(e){error(e);}};
el("reference").onchange=()=>selectReport().catch(error);
el("copy").onclick=()=>navigator.clipboard.writeText(summary).then(()=>el("copy").textContent="Resumen copiado").catch(error);
el("file").onchange=()=>{input=null;el("plan").hidden=true;};
el("prepare").onsubmit=async e=>{e.preventDefault();const file=el("file").files[0],button=e.submitter;
  input=null;el("plan").hidden=true;el("error").textContent="";button.disabled=true;
  try{if(file.size>20*1024*1024)throw Error("El máximo es 20 MiB.");
    const d=await api("/api/v3/inspect",{method:"POST",headers:{"Content-Type":/\.(tgz|tar\.gz)$/i.test(file.name)?"application/gzip":"application/zip","X-OMEGA-CSRF":"1"},body:file});
    if(file!==el("file").files[0])return;
    input=d.input_id;const p=d.profile;
    el("profile").textContent=[file.name,p.archivos+" archivos",...p.lenguajes,...p.tecnologias,...p.marcos_iac].join(" · ");
    el("motors").replaceChildren();const names={"cdxgen":"Inventario SBOM","semgrep":"Código · SAST","trivy":"Dependencias · incluye SBOM","trivy-fs":"Secretos e infraestructura"};
    for(const motor of engines){const field=node("label",names[motor]||motor),box=document.createElement("input");box.type="checkbox";box.value=motor;box.checked=true;field.prepend(box);el("motors").append(field);}
    el("plan").hidden=false;
  }catch(err){error(err);}finally{button.disabled=false;}
};
el("run").onclick=async()=>{el("run").disabled=true;try{
  const motors=[...el("motors").querySelectorAll("input:checked")].map(e=>e.value);if(!motors.length)throw Error("Elegí al menos un análisis.");
  const ev=await post("/api/evaluations",{input_id:input,priority:"normal",motors,source_name:el("file").files[0].name,branch:el("branch").value.trim(),repository_id:el("repo").value||null});
  el("plan").hidden=true;monitor(ev.id,true);
}catch(err){error(err);}finally{el("run").disabled=false;}};
let watching=0;
function monitor(id,openReport){
  clearTimeout(timer);const watch=++watching;el("live").hidden=false;el("live").scrollIntoView();
  async function poll(){try{const e=await api("/api/evaluations/"+id);if(watch!==watching)return;
    el("progress").replaceChildren(node("strong",states[e.state]||e.state));
    for(const t of e.tasks||[])el("progress").append(node("p",[t.motor,t.stage,states[t.state]||t.state,t.duration_s!=null?t.duration_s+" s":"",t.heartbeat?"Última señal "+new Date(t.heartbeat).toLocaleTimeString("es-AR"):""].filter(Boolean).join(" · ")));
    if(!["running","queued","cancelling"].includes(e.state)){if(["succeeded","partial"].includes(e.state)&&openReport){location.assign(report(id));return;}await refresh();return;}
  }catch(err){error(err);if(!el("login").hidden)return;}if(watch===watching)timer=setTimeout(poll,3000);}
  poll();
}
api("/api/session").then(start).catch(e=>{if(el("login").hidden)error(e);});
