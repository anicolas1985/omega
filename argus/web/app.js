"use strict";

// Token de laboratorio: solo memoria, nunca localStorage, cookies ni URL.
let token = null;
let session = null;
let cases = [];
let observations = [];
let events = [];
let activeView = "overview";

const $ = id => document.getElementById(id);
const executionStates={scheduled:"Programada",queued:"En cola",running:"En ejecución",succeeded:"Finalizada",partial:"Parcial",failed:"Fallida",timed_out:"Tiempo agotado",cancelled:"Cancelada"};
const stateLabels = {
  ok: ["Conforme declarado", "good"],
  deviation: ["Desviación declarada", "danger"],
  error: ["Error", "warn"],
  not_evaluated: ["No evaluado", "neutral"]
};
const toolHints = {
  "argus-core": "Colector Kubernetes de solo lectura",
  openscap: "Hardening Linux",
  kubescape: "Kubernetes posture",
  "docker-bench": "Hardening Docker",
  "acme2certifier-adcs": "Ciclo de vida PKI"
};
const titles = {
  overview: "Panel de Seguridad", controls: "Control Health", tools: "Herramientas",
  jobs: "Evaluaciones", certificates: "Certificados",
  kubernetes:"Seguridad Kubernetes", openscap:"Hardening Linux", podman:"Contenedores", akamai:"Akamai AppSec", inventory:"Inventario y conciliación", administration: "Ajustes", audit: "Auditoría"
};

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}
function clear(node) { node.replaceChildren(); }
function tag(text, kind="neutral") { return el("span", text, "tag " + kind); }
function fmtDate(value) {
  if (!value) return "Sin fecha";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Fecha inválida";
  return new Intl.DateTimeFormat("es-AR",{dateStyle:"short",timeStyle:"short"}).format(date);
}
function showNotice(message, kind="success") {
  const node = $("notice");
  node.className = "message " + kind;
  node.textContent = message;
}
function hideNotice() { $("notice").className = "message hidden"; }
function fail(message) { showNotice(message, "error"); }
function empty(parent, message) {
  clear(parent);
  parent.append(el("p", message, "empty-state"));
}
async function api(path, {method="GET", data, authToken=token}={}) {
  const headers = {"Accept": "application/json"};
  if (authToken) headers.Authorization = "Bearer " + authToken;
  if (data !== undefined) headers["Content-Type"] = "application/json";
  let response;
  try {
    response = await fetch(path, {
      method, headers,
      body: data === undefined ? undefined : JSON.stringify(data),
      credentials: "omit", cache: "no-store", redirect: "error"
    });
  } catch (_) {
    throw new Error("No fue posible conectar con ARGUS Core.");
  }
  let result;
  try { result = await response.json(); } catch (_) { result = {}; }
  if (!response.ok) {
    const err = new Error(response.status === 401 ? "Token no válido o sesión rechazada."
      : result.error || "Error HTTP " + response.status);
    err.status = response.status;
    throw err;
  }
  return result;
}
function logout(message="") {
  clearTimeout(detailTimer); detailGeneration++; selectedExecution=null; $("execution-detail").classList.add("hidden");
  document.querySelectorAll(".setup-panel").forEach(panel=>panel.replaceChildren());
  token = null; session = null; cases=[]; observations=[]; events=[];
  $("app-shell").classList.add("hidden");
  $("login-screen").classList.remove("hidden");
  $("login-form").reset();
  $("observation-form").reset();
  $("observation-form-panel").classList.add("hidden");
  $("login-error").classList.toggle("hidden", !message);
  $("login-error").textContent = message;
  hideNotice();
}
async function login(event) {
  event.preventDefault();
  const submitted = $("access-token").value.trim();
  const error = $("login-error");
  error.classList.add("hidden");
  const btn = $("login-form").querySelector("button");
  btn.disabled = true;
  try {
    const who = await api("/api/v1/session", {authToken: submitted});
    if (!["admin","viewer"].includes(who.role)) throw new Error("Rol desconocido.");
    token = submitted;
    session = who;
    $("access-token").value = "";
    $("role-badge").textContent = who.role.toUpperCase();
    $("admin-role").textContent = who.role === "admin" ? "Administrador de laboratorio" : "Consulta de laboratorio";
    $("allowed-actions").textContent = who.role === "admin"
      ? "Lectura, observaciones manuales, consulta de auditoría" : "Consulta únicamente";
    document.querySelectorAll(".admin-only").forEach(node =>
      node.classList.toggle("hidden", who.role !== "admin"));
    $("app-shell").classList.remove("hidden");
    $("login-screen").classList.add("hidden");
    const requested=location.hash.slice(1);
    goTo(Object.hasOwn(titles,requested) && (requested!=="audit"||who.role==="admin") ? requested : "overview",false);
    await reload();
  } catch (err) {
    token = null; session = null;
    error.textContent = err.message;
    error.classList.remove("hidden");
    $("login-screen").classList.remove("hidden");
    $("app-shell").classList.add("hidden");
  } finally { btn.disabled = false; }
}
function goTo(view,remember=true) {
  if (!Object.hasOwn(titles,view)) return;
  if (view === "audit" && (!session || session.role !== "admin")) return;
  if(remember && location.hash!=="#"+view)history.pushState(null,"","#"+view);
  $("menu-toggle").setAttribute("aria-expanded","false");
  activeView = view;
  clearTimeout(detailTimer); detailGeneration++;
  document.querySelectorAll(".page").forEach(node =>
    node.classList.toggle("hidden", node.id !== "view-" + view));
  document.querySelectorAll(".nav-item").forEach(node => {
    const selected = node.dataset.view === (view === "audit" ? "administration" : view);
    node.classList.toggle("active", selected);
    node.setAttribute("aria-current", selected ? "page" : "false");
  });
  if (Object.hasOwn(integrationKinds, view)) {
    const form = $("host-config");
    const kind = integrationKinds[view];
    if (form.elements.kind.value !== kind) form.reset();
    form.elements.kind.value = kind;
    const profile = kind === "openscap" || kind === "akamai";
    $("profile-label").hidden = !profile;
    $("profile-caption").textContent = kind === "akamai" ? "ID de configuración Akamai" : "Perfil XCCDF";
    form.elements.profile.disabled = !profile;
    $("mount-"+view).append($("integration-workspace"));
    renderHostIntegrations();
  }
  if(view==="jobs" && selectedExecution)showExecution(selectedExecution);
  $("breadcrumb-current").textContent = titles[view];
  hideNotice();
  $("main-content").focus({preventScroll:true});
  window.scrollTo({top:0,behavior:"instant"});
}
async function reload() {
  if (!session) return;
  $("refresh-button").disabled = true;
  try {
    const base = await Promise.all([
      api("/api/v1/cases"),
      api("/api/v1/controls"),
      session.can_read_audit ? api("/api/v1/audit") : Promise.resolve({events:[]})
    ]);
    cases = Array.isArray(base[0].cases) ? base[0].cases : [];
    observations = Array.isArray(base[1].observations) ? base[1].observations : [];
    events = Array.isArray(base[2].events) ? base[2].events : [];
    $("runtime-status-text").textContent = "Core accesible";
    renderAll();
    await loadFunctions();
    await loadHostIntegrations();
    await loadSetupProfiles();
  } catch (err) {
    $("runtime-status-text").textContent = "Error de lectura";
    if (err.status === 401) logout("La credencial dejó de ser válida.");
    else fail(err.message);
  } finally { $("refresh-button").disabled = false; }
}
let executions = [], assets = [];
async function loadExecutions() {
  try {
    const [e, a] = await Promise.all([api("/api/v1/executions"), api("/api/v1/assets")]);
    executions = e.executions || []; assets = a.assets || [];
  } catch (err) { fail(err.message); }
  renderExecutions();
}
function renderExecutions() {
  const list = $("asset-list"); clear(list);
  for (const a of assets) {
    const row = el("label", "", "stack-item");
    const box = document.createElement("input"); box.type = "checkbox"; box.value = a.id; box.disabled = !a.authorized;
    box.className = "asset-check"; row.append(box, el("span", " k8s:" + a.name + (a.authorized ? "" : " (revocado)")));
    list.append(row);
  }
  if (!assets.length) empty(list, "Sin activos autorizados.");
  const summary=$("job-summary");clear(summary);
  for(const [name,states] of [["Programadas",["scheduled"]],["En curso",["queued","running"]],["Para revisar",["partial","failed","timed_out"]]]){
    const card=el("div");card.append(el("span",name),el("strong",executions.filter(run=>states.includes(run.state)).length));summary.append(card);
  }
  const body = $("executions-tbody"); clear(body);
  $("executions-count").textContent = "(" + executions.length + ")";
  for (const x of executions) {
    const tr = document.createElement("tr");
    const id = el("button", x.id, "text-button"); id.type = "button"; id.addEventListener("click", () => showExecution(x.id));
    const c = document.createElement("td"); c.append(el("strong",x.tool==="kubescape"?"Kubescape":"Control Health"),id); tr.append(c);tr.dataset.state=x.state;
    for (const v of [executionStates[x.state]||x.state, x.scope.join(", "), x.requested_by, fmtDate(x.started) + " → " + fmtDate(x.finished), x.note || ""]) tr.append(el("td", v));
    body.append(tr);
  }
  if (!executions.length) { const tr = document.createElement("tr"); tr.append(el("td", "Sin ejecuciones.", "table-empty")); body.append(tr); }
}
let detailTimer, detailGeneration = 0, selectedExecution;
async function showExecution(id) {
  clearTimeout(detailTimer); const generation=++detailGeneration; selectedExecution=id;
  try {
    const x = await api("/api/v1/executions/" + id);
    if(generation!==detailGeneration || activeView!=="jobs") return;
    $("repeat-evaluation").hidden=session.role!=="admin";
    $("repeat-evaluation").onclick=()=>{
      $("execution-tool").value=x.tool; $("execution-due").value=""; $("execution-cadence").value="once";
      for(const box of document.querySelectorAll(".asset-check"))box.checked=!box.disabled && assets.some(a=>a.id===Number(box.value)&&x.scope.includes(a.name));
      $("execution-form").scrollIntoView();$("execution-tool").focus();
    };
    if(document.activeElement?.closest("#reschedule")===null)$("series-cadence").value=x.cadence;
    $("print-report").hidden=!x.evidence_sha256;
    $("execution-evidence").hidden=!x.evidence_sha256;
    $("reschedule").hidden=x.state!=="scheduled" || session.role!=="admin";
    $("execution-recipe").textContent=[x.recipe?.argv.join(" ").replace("{execution_id}",x.id), x.recipe && x.recipe.timeout+" s", x.due && "Programada para "+fmtDate(x.due),x.note].filter(Boolean).join(" · ");
    if(["scheduled","queued","running"].includes(x.state)) detailTimer=setTimeout(()=>showExecution(id),3000);
    $("execution-detail").classList.remove("hidden");
    $("execution-title").textContent = x.id + " · " + (executionStates[x.state]||x.state) + " · " + (x.tool_version || x.tool);
    $("execution-evidence").textContent = "Evidencia SHA-256 " + (x.evidence_sha256 || "—").slice(0, 16) + "…";
    $("execution-evidence").onclick = async (ev) => { ev.preventDefault();
      const data = await api("/api/v1/executions/" + id + "/evidence");
      const blob = new Blob([JSON.stringify(data, null, 2)], {type: "application/json"});
      const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = id + ".json"; a.click(); };
    const ch = $("execution-changes"); clear(ch);
    ch.append(el("p", x.previous ? (x.changes.length + " cambios respecto de " + x.previous) : "Primera ejecución para este alcance.", "muted"));
    for (const c of (x.changes || [])) ch.append(el("p", c.asset + " · " + c.control + ": " + (c.before || "—") + " → " + c.after));
    const body = $("execution-obs"); clear(body);
    for (const o of x.observations || []) {
      const tr = document.createElement("tr");
      tr.append(el("td", o.asset + " · " + o.control));
      const st = document.createElement("td"); st.append(tag(o.status, o.status === "ok" ? "ok" : o.status === "deviation" ? "danger" : "warn")); tr.append(st);
      tr.append(el("td", o.expected)); tr.append(el("td", o.observed)); body.append(tr);
    }
  } catch (err) { fail(err.message); }
}
$("asset-form").addEventListener("submit", async (ev) => { ev.preventDefault();
  try { await api("/api/v1/assets", {method: "POST", data: {name: $("asset-name").value.trim()}}); $("asset-name").value = ""; await loadExecutions(); }
  catch (err) { fail(err.message); } });
$("execution-form").addEventListener("submit", async (ev) => { ev.preventDefault();
  const ids = [...document.querySelectorAll(".asset-check:checked")].map(b => Number(b.value));
  try { const x = await api("/api/v1/executions", {method: "POST", data: {tool: $("execution-tool").value, assets: ids, cadence:$("execution-cadence").value, due: $("execution-due").value ? new Date($("execution-due").value).toISOString() : null}});
    showNotice("Evaluación creada: " + x.id); await loadExecutions(); await showExecution(x.id); $("execution-detail").scrollIntoView(); }
  catch (err) { fail(err.message); } });
function renderAll() {
  loadExecutions();
  renderSummary();
  renderControls();
  renderTools();
  renderAudit();
}
$("open-deviations").onclick=()=>{
  goTo("controls");$("control-filter").value="deviation";$("control-search").value="";renderControls();
};
function renderSummary() {
  const profile=$("control-profile");clear(profile);
  const deviations=observations.filter(item=>item.status==="deviation").length;
  $("metric-deviations").textContent=observations.length?deviations:"—";
  $("focus-context").textContent=observations.length?"Sobre "+observations.length+" observaciones cargadas":"Todavía no hay observaciones para evaluar.";
  $("open-deviations").disabled=!deviations;
  for(const [state,label] of [["deviation","Desviaciones"],["ok","Conformes"],["not_evaluated","Sin evaluar"],["error","Errores"]]){
    const count=observations.filter(item=>item.status===state).length;
    const line=el("div","","result-band"),bar=document.createElement("meter");
    line.dataset.state=state;bar.max=Math.max(observations.length,1);bar.value=count;bar.setAttribute("aria-label",label);
    line.append(el("span",label),el("strong",observations.length?count:"—"),bar);profile.append(line);
  }
  $("metric-total").textContent = observations.length.toLocaleString("es-AR");

  $("metric-unknown").textContent = observations.filter(o=>o.status==="error"||o.status==="not_evaluated").length.toLocaleString("es-AR");
  $("metric-engines").textContent = cases.filter(c => c.status==="active").length.toLocaleString("es-AR");
  const node = $("recent-observations");
  clear(node);
  if (!observations.length) { empty(node, "Aún no hay observaciones registradas."); return; }
  observations.slice(0,5).forEach(item => {
    const row=el("div",null,"row-item");
    const meta=el("div",null,"row-detail");
    meta.append(el("strong",item.asset + " · " + item.control));
    meta.append(el("small",fmtDate(item.observed_at) + " · " + item.source));
    row.append(el("span",null,"status-dot " + (item.status==="ok"?"ready":item.status==="deviation"?"off":"")));
    row.append(meta);
    row.append(tag(...(stateLabels[item.status]||["Desconocido","neutral"])));
    node.append(row);
  });
}
function renderControls() {
  const query=$("control-search").value.trim().toLowerCase();
  const status=$("control-filter").value;
  const records=observations.filter(item =>
    (status==="all"||item.status===status) &&
    (!query||[item.asset,item.control,item.source,item.observed,item.expected]
      .some(value=>String(value||"").toLowerCase().includes(query)))
  );
  $("controls-count").textContent="("+records.length.toLocaleString("es-AR")+")";
  const tbody=$("controls-tbody");
  clear(tbody);
  if (!records.length) {
    const tr=el("tr");const td=el("td",observations.length?"No hay registros para ese filtro.":"Todavía no hay observaciones.","table-empty");
    td.colSpan=6;tr.append(td);tbody.append(tr);return;
  }
  records.forEach(item=>{
    const tr=el("tr");
    const first=el("td");first.append(el("strong",item.asset));first.append(el("small",item.control));tr.append(first);
    const second=el("td");second.append(tag(...(stateLabels[item.status]||["Desconocido","neutral"])));tr.append(second);
    const third=el("td");third.append(el("strong",item.expected));third.append(el("small",item.observed||"Sin valor observado"));tr.append(third);
    tr.append(el("td",item.source));
    tr.append(el("td",fmtDate(item.observed_at)));
    const evidence=el("td",item.evidence||"Sin evidencia","evidence");
    if(item.execution_id){
      const open=el("button","Ver evaluación","text-button");
      open.onclick=async()=>{goTo("jobs");await showExecution(item.execution_id);$("execution-detail").scrollIntoView();};
      evidence.append(open);
    }
    tr.append(evidence);
    tbody.append(tr);
  });
}
function renderTools() {
  const grid=$("tool-cards");clear(grid);
  cases.forEach(item=>{
    const card=el("article",null,"tool-card");
    const top=el("div",null,"tool-top");
    top.append(el("span",item.id,"tool-id"));
    const state=item.status==="prototype"?["Prototipo","warn"]:item.status==="active"?["Habilitado","good"]:["Ejecución deshabilitada","neutral"];
    top.append(tag(...state));card.append(top);
    card.append(el("h2",item.name));
    card.append(el("p",item.description));
    const bottom=el("div",null,"tool-bottom");
    bottom.append(el("small",toolHints[item.engine]||item.mode));
    bottom.append(el("small",item.engine));
    card.append(bottom);grid.append(card);
  });
}
function renderAudit() {
  const tbody=$("audit-tbody");clear(tbody);
  $("audit-count").textContent="("+events.length.toLocaleString("es-AR")+")";
  if (!events.length) {
    const tr=el("tr");const td=el("td","Sin eventos de escritura registrados.","table-empty");td.colSpan=4;tr.append(td);tbody.append(tr);return;
  }
  events.forEach(item=>{
    const tr=el("tr");
    [item.action,item.resource,item.actor,fmtDate(item.at)].forEach(value=>tr.append(el("td",value)));
    tbody.append(tr);
  });
}
async function saveObservation(event) {
  event.preventDefault();
  if (!session?.can_create_observations) {fail("Tu rol no permite registrar observaciones.");return;}
  const button=$("observation-form").querySelector('button[type="submit"]');
  const form=new FormData($("observation-form"));
  const data=Object.fromEntries(["asset","control","expected","observed","status","source","evidence"].map(key=>[key,String(form.get(key)||"").trim()]));
  if ((data.status==="ok"||data.status==="deviation") && (!data.observed||!data.evidence)) {
    fail("Las observaciones conformes o con desviación requieren estado observado y evidencia.");return;
  }
  button.disabled=true;
  try {
    await api("/api/v1/controls",{method:"POST",data});
    $("observation-form").reset();
    $("observation-form-panel").classList.add("hidden");
    await reload();
    goTo("controls");
    showNotice("Observación manual registrada. No representa una verificación automática.");
  } catch(err) {
    if (err.status===401) logout("La sesión ya no es válida."); else fail(err.message);
  } finally {button.disabled=false;}
}

$("login-form").addEventListener("submit",login);
$("logout-button").addEventListener("click",()=>logout());
$("refresh-button").addEventListener("click",reload);
$("menu-toggle").onclick=()=>{
  const toggle=$("menu-toggle");toggle.setAttribute("aria-expanded",String(toggle.getAttribute("aria-expanded")!=="true"));
};
window.addEventListener("popstate",()=>{if(session)goTo(location.hash.slice(1)||"overview",false);});
$("nav").addEventListener("click",event=>{
  const button=event.target.closest("button[data-view]");
  if(button)goTo(button.dataset.view);
});
document.addEventListener("click",event=>{
  const button=event.target.closest('button[data-view]');
  if(button && !button.closest("#nav"))goTo(button.dataset.view);
});
$("new-observation-btn").addEventListener("click",()=>{
  if(session?.can_create_observations){
    $("observation-form-panel").classList.remove("hidden");
    $("observation-form-panel").scrollIntoView({behavior:"smooth",block:"start"});
  }
});
$("close-observation-form").addEventListener("click",()=>$("observation-form-panel").classList.add("hidden"));
$("observation-form").addEventListener("submit",saveObservation);
$("control-search").addEventListener("input",renderControls);
$("control-filter").addEventListener("change",renderControls);

const integrationKinds = {openscap:"openscap", podman:"podman", certificates:"tls", akamai:"akamai"};
let hostIntegrations = [];
async function loadHostIntegrations() {
  const inventory = await api("/api/v1/inventory");
  $("inventory-result").textContent = inventory.configured ? inventory.items.map(x=>x.host+" · "+x.kind+" · "+x.status).join(" | ") || "Inventario vacío" : "Pendiente de inventario esperado";
  const traces = await api("/api/v1/runtime-traces");
  const history = $("runtime-traces");
  history.replaceChildren(...traces.items.map(r => el("p",[r.contract.product,r.contract.evaluation,
    r.runtime.environment,r.runtime.namespace,r.runtime.workload,r.status,r.execution].filter(Boolean).join(" · "))));
  if (!traces.items.length) history.append(el("p","Aún no se recibió evidencia de despliegue."));
  hostIntegrations = (await api("/api/v1/integrations")).items;
  renderHostIntegrations();
}
function renderHostIntegrations() {
  const list = $("host-integrations");
  const items = hostIntegrations.filter(item => item.kind === integrationKinds[activeView]);
  clear(list);
  if (!items.length) list.append(el("p","Disponible para configurar. Aún no hay hosts registrados."));
  for (const item of items) {
    const row = el("div");
    row.append(el("strong", [item.host,item.kind,item.profile].filter(Boolean).join(" · ")),
      el("p", item.imported_at ? "Informe procesado el " + fmtDate(item.imported_at) : "Configurado · pendiente de informe"));
    if (session?.role === "admin") {
      const file = el("input");
      file.type = "file";
      file.setAttribute("aria-label", "Informe de " + item.host);
      const button = el("button","Procesar informe","button");
      button.onclick = async () => {
        try {
          const report = file.files[0];
          if (!report || report.size > 1048576) throw new Error("Elegí un informe de hasta 1 MiB.");
          button.disabled = true;
          const response = await fetch("/api/v1/integrations/"+item.id+"/report", {
            method:"POST", credentials:"omit", redirect:"error",
            headers:{Authorization:"Bearer "+token}, body:report
          });
          const result = await response.json();
          if (!response.ok) throw new Error(result.error);
          await reload();
        } catch (err) { fail(err.message); } finally { button.disabled = false; }
      };
      const rotate = el("button","Generar o rotar credencial del colector","button");
      rotate.onclick = async () => {
        if (!confirm("Generar una credencial para esta integración invalida la anterior. ¿Continuar?")) return;
        try {
          const result = await api("/api/v1/integrations/"+item.id+"/collector-key",{method:"POST"});
          prompt("Guardá la credencial en el host del colector. Integración "+item.id,result.token);
        } catch (err) { fail(err.message); }
      };
      const trial=el("button","Probar informe","button");
      const feedback=el("output");feedback.setAttribute("aria-live","polite");
      trial.onclick=async()=>{
        try {
          const report=file.files[0];
          if(!report || report.size>1048576)throw Error("Elegí un informe de hasta 1 MiB.");
          trial.disabled=true;
          const response=await fetch("/api/v1/integrations/"+item.id+"/test",{method:"POST",headers:{Authorization:"Bearer "+token},credentials:"omit",redirect:"error",body:report});
          const result=await response.json();if(!response.ok)throw Error(result.error);
          feedback.textContent="Prueba completada. "+result.controls+" controles interpretados. El historial conserva los registros anteriores.";
        }catch(err){feedback.textContent=err.message;}finally{trial.disabled=false;}
      };
      row.append(file, trial,button, rotate,feedback);
      if (item.collected_at) row.append(el("p","Última recolección directa: "+fmtDate(item.collected_at)));
    }
    list.append(row);
  }
}
$("host-config").onsubmit = async event => {
  event.preventDefault();
  const form = event.currentTarget;
  try {
    await api("/api/v1/integrations",{method:"POST",data:Object.fromEntries(new FormData(form))});
    form.reset();
    form.elements.kind.value = integrationKinds[activeView];
    await loadHostIntegrations();
  } catch (err) { fail(err.message); }
};

$("inventory-file").onchange=async event=>{
  try{
    const file=event.target.files[0];
    if(!file || file.size>1048576) throw Error("Elegí un JSON de hasta 1 MiB.");
    const data=JSON.parse(await file.text());
    if(!confirm("¿Reemplazar el inventario esperado por este archivo?")) return;
    await api("/api/v1/inventory",{method:"POST",data});await loadHostIntegrations();
  }catch(err){fail(err.message);}finally{event.target.value="";}
};

$("reschedule-scope").onchange=()=>{$("series-cadence").disabled=$("reschedule-scope").value!=="series";};
$("cancel-schedule").onclick=async()=>{
  if(!window.confirm("¿Cancelar la próxima ejecución y las siguientes de esta programación?"))return;
  try{await api("/api/v1/reschedule",{method:"POST",data:{id:selectedExecution,cancel:true}});await loadExecutions();await showExecution(selectedExecution);}catch(err){fail(err.message);}
};
$("reschedule").onsubmit=async event=>{
  event.preventDefault();
  try {await api("/api/v1/reschedule",{method:"POST",data:{id:selectedExecution,series:$("reschedule-scope").value==="series",cadence:$("series-cadence").value,due:new Date($("new-due").value).toISOString()}});
    await showExecution(selectedExecution);
  } catch(err){fail(err.message);}
};
async function loadFunctions(){
  const {items}=await api("/api/v1/functions");
  const list=$("function-library");clear(list);
  function functionCard(f){
    const card=el("article","","panel");
    card.append(el("h2",f.name),el("pre",f.argv.join(" ")),el("p","ServiceAccount "+f.service_account+" · UID "+f.uid+" · límite "+f.timeout+" s · alcance: namespaces autorizados"));
    if(session.role==="admin"){
      const edit=el("details"),summary=el("summary","Editar comando"),form=el("form");
      const seconds=el("input"); seconds.type="number";seconds.min=30;seconds.max=1800;seconds.required=true;seconds.value=f.timeout;
      const timeoutLabel=el("label","Tiempo máximo (segundos)");timeoutLabel.append(seconds);
      const flag=el("input");flag.type="checkbox";flag.checked=f.unbuffered;
      const option=el("label","Salida inmediata de Python (-u)");option.prepend(flag);
      form.append(timeoutLabel,option,el("button","Guardar comando"));
      form.onsubmit=async ev=>{ev.preventDefault();try{await api("/api/v1/functions",{method:"POST",data:{tool:f.tool,timeout:Number(seconds.value),unbuffered:flag.checked}});await loadFunctions();showNotice("Comando guardado.");}catch(err){fail(err.message);}};
      edit.append(summary,form);card.append(edit);
      const test=el("button","Probar comando");test.onclick=()=>{goTo("jobs");$("execution-tool").value=f.tool;$("execution-due").value="";$("execution-cadence").value="once";showNotice("Seleccioná el namespace autorizado y creá la evaluación.");$("asset-list").scrollIntoView();};card.append(test);
    }
    return card;
  }
  $("kube-settings").replaceChildren(...items.map(functionCard));
  items.forEach(f=>list.append(functionCard(f)));
  const adapters=[
    ["Podman","podman info --format json","Hostname y parámetros de seguridad del host."],
    ["OpenSCAP","oscap xccdf eval --profile <perfil> --results <informe> <datastream>","El colector requiere perfil XCCDF y datastream en el host."],
    ["TLS","TLS con SNI → certificado público PEM","El host y puerto se configuran en el colector."],
    ["Akamai","GET /appsec/v1/configs/{id}","Requiere configuración y credencial de lectura EdgeGrid en el colector."]
  ];
  for(const [name,syntax,requirements] of adapters){
    const card=el("article","","panel");card.append(el("h2",name),el("pre",syntax),el("p",requirements+" · Identidad: usuario del proceso en el host."));
    const settings=el("button","Configurar o probar informe");settings.onclick=()=>{goTo(name==="TLS" ? "certificates" : name.toLowerCase());};
    card.append(settings);list.append(card);
  }
}

$("print-report").onclick=()=>window.print();

const setupTitles={entra:"Acceso con Microsoft Entra ID",openscap:"OpenSCAP",tls:"Colector de certificados TLS",acme:"acme2certifier y Microsoft AD CS",podman:"Colector Podman","docker-bench":"Docker Bench Security",akamai:"Colector Akamai AppSec"};
async function loadSetupProfiles(){
  const {fields,items}=await api("/api/v1/setup-profiles");
  for(const [kind,defs] of Object.entries(fields)){
    const container=$("setup-"+kind),saved=items.filter(i=>i.kind===kind);
    const details=el("details"),panel=el("div"),heading=el("summary",setupTitles[kind]+" · "+(session?.role==="admin"?(saved.length?saved.length+" perfiles":"Configurar"):"Parámetros"));
    details.open=kind==="openscap"||kind==="akamai";
    details.append(heading,panel);container.replaceChildren(details);
    const status=kind==="entra"?"Perfil de despliegue. El estado efectivo de SSO se muestra en Sesión y permisos.":kind==="acme"?"Perfil para preparar ACME y AD CS. La CA externa requiere instalación y validación.":
      kind==="docker-bench"?"Perfil de planificación. El ejecutor Docker Bench está deshabilitado.":
      "Parámetros del colector externo. La recepción de evidencia se verifica por fuente.";
    panel.append(el("p",status));
    if(session?.role!=="admin"){panel.append(el("p","Parámetros: "+defs.map(d=>d[1]).join(" · ")),el("p","La edición de perfiles requiere administración."));continue;}
    const chooser=el("select"), newProfile=el("option","Nuevo perfil");newProfile.value="";chooser.append(newProfile);
    for(const p of saved){const option=el("option",p.name);option.value=p.name;chooser.append(option);}
    const pick=el("label","Perfil guardado");pick.append(chooser);panel.append(pick);
    const form=el("form",null,"form-grid"),name=el("input"),nameLabel=el("label","Nombre del perfil");
    name.required=true;name.maxLength=80;nameLabel.append(name);form.append(nameLabel);
    const inputs={};
    for(const [key,label,typ] of defs){
      const input=el("input");input.name=key;input.maxLength=400;
      input.type=({url:"url",email:"email",port:"number",seconds:"number",number:"text"})[typ]||"text";
      const field=el("label",label);field.append(input);inputs[key]=input;form.append(field);
    }
    const submit=el("button","Guardar perfil","button primary"),feedback=el("output");feedback.setAttribute("role","status");
    form.append(submit,feedback);panel.append(form);
    let current=null;
    function fill(){
      current=saved.find(p=>p.name===chooser.value)||null;
      name.value=current?.name||"";name.readOnly=Boolean(current);
      for(const [k,input] of Object.entries(inputs))input.value=current?.values[k]||"";
      feedback.textContent=current?"Perfil guardado · versión "+current.revision:"";
    }
    chooser.onchange=fill;
    if(saved.length)chooser.value=saved[0].name;
    fill();
    form.onsubmit=async ev=>{
      ev.preventDefault();submit.disabled=true;
      try{
        const values=Object.fromEntries(Object.entries(inputs).map(([k,input])=>[k,input.value.trim()]));
        const next=await api("/api/v1/setup-profiles",{method:"POST",data:{kind,name:name.value,values,revision:current?.revision||0}});
        const index=saved.findIndex(p=>p.name===next.name);
        if(index<0){saved.push(next);const o=el("option",next.name);o.value=next.name;chooser.append(o);}else saved[index]=next;
        chooser.value=next.name;fill();heading.textContent=setupTitles[kind]+" · "+saved.length+" perfil(es)";
      }catch(err){feedback.textContent=err.message;}finally{submit.disabled=false;}
    };
    if(["akamai","podman","tls","openscap"].includes(kind)){
      const use=el("button","Registrar fuente y descargar JSON para el colector","button");
      use.onclick=async()=>{
        if(!current){feedback.textContent="Guardá el perfil primero.";return;}
        try{
          const required=["host","argus_url","token_file",...({akamai:["profile","edgerc"],openscap:["profile","datastream"]}[kind]||[])];
          const missing=defs.filter(([k])=>required.includes(k)&&!current.values[k]);
          if(missing.length)throw Error("Completá y guardá: "+missing.map(d=>d[1]).join(", "));
          const obj={kind,host:current.values.host,profile:current.values.profile||""};
          const result=await api("/api/v1/integrations",{method:"POST",data:obj});
          await loadHostIntegrations();
          feedback.textContent="Fuente registrada. Podés probar su informe debajo.";
          const config={...current.values,...obj,integration_id:result.id};
          downloadProfile(current.name,config);
        }catch(err){feedback.textContent=err.message;}
      };panel.append(use);
    }else{
      const download=el("button","Exportar parámetros guardados","button");
      download.onclick=()=>{if(current)downloadProfile(current.name,current.values);else feedback.textContent="Guardá el perfil primero.";};panel.append(download);
    }
  }
}
function downloadProfile(name,values){
  const url=URL.createObjectURL(new Blob([JSON.stringify(values,null,2)],{type:"application/json"}));
  const a=el("a");a.href=url;a.download=name+".json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
