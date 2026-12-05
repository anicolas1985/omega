"use strict";

// Pantalla "Validaciones DAST": por evaluación, cada hallazgo probado en el pod efímero y sellado.
const dastLabels={validado:"Validado",descartado:"Descartado",no_probado:"No probado"};
const dastSentence={validado:"validado",descartado:"descarta",no_probado:"no probado"};
let dastVersion=0;

function dastMessage(text){el("dast-message").textContent=text;}

function dastPod(){
  // Diagrama del pod: la app y el arnés comparten red de pod, sin salida.
  const pod=node("div","");
  pod.className="dast-pod";
  pod.append(node("span","Pod efímero sellado: sin red de salida"));
  const boxes=node("div","");
  boxes.className="dast-pod-boxes";
  const app=node("div","Aplicación (localhost:8080)");app.className="dast-box";
  const arnes=node("div","Arnés (valida)");arnes.className="dast-box";
  boxes.append(app,node("span","⇄"),arnes);
  pod.append(boxes);
  return pod;
}

function dastCard(r){
  const card=node("article","");
  card.className="dast-card";
  card.dataset.estado=r.estado;
  const head=node("div","");
  head.className="dast-card-head";
  head.append(node("strong",r.hallazgo),node("span",dastLabels[r.estado]||r.estado));
  head.lastChild.className="run-badge";
  head.lastChild.dataset.state=r.estado==="validado"?"succeeded":r.estado==="descartado"?"blocked":"queued";
  card.append(head);
  card.append(node("p","Prueba hecha en contenedor efímero: "+(dastSentence[r.estado]||r.estado)+" hallazgo "+r.hallazgo+"."));
  const detalle=[r.metodo,r.ruta,r.estado_http!=null?"HTTP "+r.estado_http:""].filter(Boolean).join(" · ");
  if(detalle)card.append(node("small",detalle));
  if(r.motivo)card.append(node("small",r.motivo));
  if(r.fragmento){const pre=node("pre",r.fragmento);pre.className="dast-evidencia";card.append(pre);}
  return card;
}

function renderDast(data){
  const out=el("dast-results");
  out.replaceChildren();
  if(!data.resultados.length){
    out.append(node("p","Esta evaluación todavía no tiene validaciones dinámicas."));
    return;
  }
  const resumen=node("p","");
  resumen.className="dast-resumen";
  resumen.textContent=Object.entries(dastLabels).map(([e,l])=>l+": "+(data.resumen[e]||0)).join(" · ");
  out.append(dastPod(),resumen,...data.resultados.map(dastCard));
  const origen=data.resultados[0];
  if(origen.imagen||origen.commit_sha)out.append(node("small","Imagen: "+(origen.imagen||"—")+" · commit: "+(origen.commit_sha||"—")));
}

async function openDast(){
  const version=++dastVersion;
  const evaluaciones=(await api("/api/v3/evaluations")).evaluations;
  if(version!==dastVersion)return;
  const opciones=evaluaciones.map(e=>[(e.repository||e.source_name||e.id)+" · "+(e.created||""),e.id]);
  setOptions("dast-evaluation",opciones);
  await loadDast();
}

async function loadDast(){
  const version=dastVersion;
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
