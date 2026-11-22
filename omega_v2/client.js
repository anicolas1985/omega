"use strict";
const el = id => document.getElementById(id);
const headers = {"X-OMEGA-CSRF":"1"};
async function api(path, options={}) {
  const r = await fetch(path, {cache:"no-store", ...options});
  const obj = await r.json();
  if (!r.ok) throw new Error(obj.error || "Error del servicio");
  return obj;
}
const labels = {queued:"En cola",running:"En ejecución",cancelling:"Cancelando",cancelled:"Cancelada",
  succeeded:"Finalizada",partial:"Parcial",blocked:"Bloqueada",failed:"Fallida",timed_out:"Tiempo agotado"};
const priorities = {critica:"Crítica",alta:"Alta",normal:"Normal",baja:"Baja"};
el("source").addEventListener("change", () => el("zip-wrap").classList.toggle("hidden",el("source").value!=="zip"));
el("new-evaluation").addEventListener("submit", async e => {
  e.preventDefault();
  const status = el("new-status"); status.textContent="Creando evaluación…";
  try {
    let input_id="demo";
    if(el("source").value==="zip"){
      const file=el("zip").files[0]; if(!file)throw new Error("Seleccioná un ZIP.");
      if(file.size>20*1024*1024)throw new Error("El ZIP supera 20 MiB.");
      const up=await api("/api/upload",{method:"POST",headers:{...headers,"Content-Type":"application/zip"},body:file});
      input_id=up.input_id;
    }
    const ev=await api("/api/evaluations",{method:"POST",headers:{...headers,"Content-Type":"application/json"},
      body:JSON.stringify({input_id,priority:el("priority").value})});
    status.textContent="Evaluación en cola: "+ev.id;
    await refresh();
  } catch(err){status.textContent=err.message;}
});
async function cancel(id){
  if(!confirm("¿Cancelar "+id+"?"))return;
  try{await api("/api/evaluations/"+id+"/cancel",{method:"POST",headers});await refresh();}
  catch(err){alert(err.message);}
}
async function detail(id){
  try{
    const ev=await api("/api/evaluations/"+id);
    const wrap=el("detail-body");wrap.replaceChildren();
    const p=document.createElement("p");
    p.textContent=ev.id+" · "+(labels[ev.state]||ev.state)+" · "+(ev.note||"Sin observaciones");
    wrap.append(p);
    if(!ev.artifacts.length){const empty=document.createElement("p");empty.textContent="Todavía no hay artefactos recuperados.";wrap.append(empty);}
    for(const art of ev.artifacts){
      const a=document.createElement("a");
      a.href="/api/evaluations/"+id+"/artifacts/"+art.motor;
      a.textContent=art.motor+" · JSON original · "+art.sha256.slice(0,14)+"…";
      a.setAttribute("download",id+"-"+art.motor+".json");a.className="artifact";wrap.append(a);
    }
    el("detail").classList.remove("hidden");
  }catch(err){alert(err.message);}
}
async function refresh(){
  try{
    const r=await api("/api/evaluations");
    const body=el("evaluations");body.replaceChildren();
    if(!r.evaluations.length){const tr=document.createElement("tr");const td=document.createElement("td");
      td.colSpan=5;td.textContent="Sin evaluaciones todavía";tr.append(td);body.append(tr);return;}
    for(const ev of r.evaluations){
      const tr=document.createElement("tr");
      for(const val of [ev.id,priorities[ev.priority]||ev.priority,labels[ev.state]||ev.state,
        new Date(ev.created).toLocaleString("es-AR")]){
        const td=document.createElement("td");td.textContent=val;tr.append(td);
      }
      const td=document.createElement("td");
      const btn=document.createElement("button");btn.className="small secondary";btn.textContent="Ver";
      btn.addEventListener("click",()=>detail(ev.id));td.append(btn);
      if(["queued","running","cancelling"].includes(ev.state)&&ev.state!=="cancelling"){
        const stop=document.createElement("button");stop.className="small danger";stop.textContent="Cancelar";
        stop.addEventListener("click",()=>cancel(ev.id));td.append(stop);
      }
      tr.append(td);body.append(tr);
    }
  }catch(err){el("evaluations").textContent="Error: "+err.message;}
}
el("refresh").addEventListener("click",refresh);
refresh();setInterval(refresh,5000);
