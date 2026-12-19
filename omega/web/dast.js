"use strict";

const dastLabels={validado:"Confirmado",descartado:"Descartado",no_probado:"No probado",
  inconcluso:"Inconcluso",no_aplicable:"No aplicable",error_tecnico:"Error técnico"};
let dastVersion=0;

function dastMessage(text){el("dast-message").textContent=text;}

function dastOrigen(carga){
  if(!carga)return "Origen sin registrar";
  return carga.origen==="motor"?"Motor experimental":"Importación por API · "+(carga.actor||"sin autor registrado");
}

function dastCobertura(c){
  return c.aplicables?c.con_veredicto+" de "+c.aplicables+" resultados aplicables con veredicto · Pendientes "+c.pendientes:"Sin resultados aplicables";
}

function dastCard(r){
  const card=node("article","");
  card.className="dast-card";
  card.dataset.estado=r.estado;
  const head=node("div","");
  head.className="dast-card-head";
  head.append(node("strong",r.hallazgo),node("span",dastLabels[r.estado]||r.estado));
  head.lastChild.className="run-badge";
  head.lastChild.dataset.state=["validado","error_tecnico"].includes(r.estado)?"failed":"queued";
  card.append(head);
  const detalle=[r.metodo,r.ruta,r.estado_http!=null?"HTTP "+r.estado_http:""].filter(Boolean).join(" · ");
  if(detalle)card.append(node("small",detalle));
  if(r.motivo)card.append(node("small",r.motivo));
  if(r.imagen||r.commit_sha)card.append(node("small","Imagen "+(r.imagen||"—")+" · commit "+(r.commit_sha||"—")));
  if(r.fragmento){const pre=node("pre",r.fragmento);pre.className="dast-evidencia";card.append(pre);}
  return card;
}

function renderDast(data){
  const out=el("dast-results");
  out.replaceChildren();
  const historial=data.historial||[];
  if(!data.resultados.length&&!historial.length){
    out.append(node("p","Esta evaluación todavía no tiene validaciones dinámicas."));
    return;
  }
  out.append(node("strong",dastOrigen(historial[0])));
  if(data.cobertura)out.append(node("p",dastCobertura(data.cobertura)));
  if(!data.resultados.length)out.append(node("p","La última carga está vacía. No acredita cobertura."));
  else{
    const resumen=node("p",Object.entries(dastLabels).map(([e,l])=>l+": "+(data.resumen[e]||0)).join(" · "));
    resumen.className="dast-resumen";
    out.append(resumen,...data.resultados.map(dastCard));
  }
  if(historial.length){
    const history=node("details","");
    history.append(node("summary","Historial de cargas ("+historial.length+" más recientes)"));
    for(const carga of historial){
      const item=node("article","");
      item.className="dast-card";
      item.append(node("strong",localTime(carga.registrado_en)+" · "+dastOrigen(carga)),
        node("span",dastCobertura(carga.cobertura)+" · Confirmados "+carga.resumen.validado),
        node("small","SHA-256 "+carga.sha256));
      history.append(item);
    }
    out.append(history);
  }
}

async function openDast(){
  const version=++dastVersion;
  el("dast-results").replaceChildren();
  dastMessage("");
  const evaluaciones=(await api("/api/v3/evaluations")).evaluations;
  if(version!==dastVersion)return;
  const opciones=evaluaciones.map(e=>[(e.repository||e.source_name||e.id)+(e.branch?" · "+e.branch:"")+" · "+localTime(e.created),e.id]);
  setOptions("dast-evaluation",opciones);
  await loadDast();
}

async function loadDast(){
  const version=++dastVersion;
  el("dast-results").replaceChildren();
  dastMessage("");
  const id=el("dast-evaluation").value;
  if(!id){el("dast-results").replaceChildren(node("p","Todavía no hay evaluaciones."));return;}
  try{
    const data=await api("/api/evaluations/"+encodeURIComponent(id)+"/dast");
    if(version!==dastVersion)return;
    renderDast(data);
    dastMessage("");
  }catch(err){
    if(version===dastVersion)dastMessage(err.message);
  }
}

el("dast-evaluation").onchange=()=>loadDast().catch(err=>dastMessage(err.message));
