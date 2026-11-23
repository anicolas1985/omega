"use strict";

// Token deliberadamente solo en memoria; no se guarda en storage ni en cookies.
const state = {
  token: "", role: "", view: "overview",
  summary: {}, baselines: [], observations: [], cases: [], audit: [], system: {}
};
const $ = (id) => document.getElementById(id);
const LABELS = {
  overview: "Vista general", controls: "Control Health",
  tools: "Herramientas", audit: "Auditoría", settings: "Administración"
};
const STATUS = {
  ok: ["Conforme declarado", "ok", "#82dac1"],
  deviation: ["Desviación declarada", "deviation", "#f7bf69"],
  error: ["Error", "error", "#f18892"],
  not_evaluated: ["No evaluado", "not_evaluated", "#8291a9"],
  disabled: ["Inactivo", "disabled", "#8291a9"]
};
let toastTimer;

function element(tag, className = "", text = null) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== null && text !== undefined) node.textContent = String(text);
  return node;
}
function textOr(value, fallback = "—") {
  return value === null || value === undefined || value === "" ? fallback : String(value);
}
function fmtDate(iso) {
  if (!iso) return "Sin registro";
  const date = new Date(iso);
  return Number.isNaN(date.valueOf()) ? String(iso) : date.toLocaleString("es-AR", {timeZone: "UTC", hour12: false});
}
function showToast(message, isError = false) {
  const box = $("toast");
  box.textContent = message;
  box.classList.toggle("error", isError);
  box.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { box.hidden = true; }, 6000);
}
async function api(path, method = "GET", payload = null) {
  const headers = {"Authorization": "Bearer " + state.token};
  if (payload !== null) headers["Content-Type"] = "application/json";
  let response;
  try {
    response = await fetch(path, {
      method, headers, credentials: "omit",
      cache: "no-store", redirect: "error",
      body: payload === null ? undefined : JSON.stringify(payload)
    });
  } catch (_) {
    throw new Error("No se pudo comunicar con ARGUS Core");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401) throw new Error("Acceso denegado: token inválido");
    if (response.status === 403) throw new Error("Permiso insuficiente para esa operación");
    throw new Error(data.error || "Error HTTP " + response.status);
  }
  return data;
}
function switchView(view) {
  if (!state.token) return;
  if (view === "audit" && state.role !== "admin") {
    showToast("La auditoría está disponible exclusivamente para Admin.", true);
    return;
  }
  if (!Object.hasOwn(LABELS, view)) return;
  state.view = view;
  $("breadcrumb-current").textContent = LABELS[view];
  document.querySelectorAll(".view-panel").forEach(panel => {
    panel.hidden = panel.id !== "view-" + view;
  });
  document.querySelectorAll("[data-view]").forEach(button => {
    const selected = button.dataset.view === view;
    button.classList.toggle("selected", selected);
    button.setAttribute("aria-current", selected ? "page" : "false");
  });
}
function updateSession(role) {
  state.role = role;
  $("auth-panel").hidden = !!role;
  $("workspace").hidden = !role;
  $("refresh-btn").hidden = !role;
  $("logout-btn").hidden = !role;
  $("role-chip").hidden = !role;
  $("role-chip").textContent = role ? role.toUpperCase() : "";
  $("top-status").classList.toggle("connected", !!role);
  $("top-status").lastChild.textContent = role ? " Sesión de laboratorio" : " Sin sesión";
  document.querySelectorAll(".admin-only").forEach(el => { el.hidden = role !== "admin"; });
  $("audit-lock").textContent = role === "admin" ? "HABILITADO" : "ADMIN";
  $("baseline-form").hidden = true;
  $("observation-form").hidden = true;
  if (role) switchView(state.view === "audit" && role !== "admin" ? "overview" : state.view);
}
function logout() {
  state.token = "";
  state.role = "";
  state.baselines = [];
  state.observations = [];
  state.audit = [];
  $("login-form").reset();
  updateSession("");
  $("breadcrumb-current").textContent = "Acceso";
}
async function refresh() {
  const [summary, baselines, controls, cases, system, audit] = await Promise.all([
    api("/api/v1/summary"),
    api("/api/v1/baselines"),
    api("/api/v1/controls"),
    api("/api/v1/cases"),
    api("/api/v1/system"),
    state.role === "admin" ? api("/api/v1/audit") : Promise.resolve({events: []}),
  ]);
  state.summary = summary;
  state.baselines = baselines.baselines || [];
  state.observations = controls.observations || [];
  state.cases = cases.cases || [];
  state.audit = audit.events || [];
  state.system = system;
  renderOverview();
  renderBaselines();
  renderObservations();
  renderTools();
  renderAudit();
  renderSettings();
}
function renderOverview() {
  const summary = state.summary;
  const counts = summary.by_status || {};
  const unknown = (counts.not_evaluated || 0) + (counts.error || 0);
  $("metric-active").textContent = summary.active || 0;
  $("metric-ok").textContent = counts.ok || 0;
  $("metric-deviation").textContent = counts.deviation || 0;
  $("metric-unknown").textContent = unknown;
  $("metric-observations").textContent = summary.observations_total || 0;
  $("baseline-count").textContent = (summary.active || 0) + " controles activos";
  const bar = $("status-bar");
  const legend = $("status-legend");
  bar.replaceChildren();
  legend.replaceChildren();
  const total = summary.active || 0;
  for (const status of ["ok", "deviation", "error", "not_evaluated"]) {
    const [label, , color] = STATUS[status];
    const count = counts[status] || 0;
    if (count > 0) {
      const segment = element("span");
      segment.style.width = ((count * 100) / total) + "%";
      segment.style.backgroundColor = color;
      bar.appendChild(segment);
    }
    const item = element("span", "legend-item");
    const dot = element("span", "legend-swatch");
    dot.style.backgroundColor = color;
    item.append(dot, element("span", "", label + ": " + count));
    legend.appendChild(item);
  }
}
function badge(status) {
  const [label, css] = STATUS[status] || STATUS.not_evaluated;
  return element("span", "pill pill-" + css, label);
}
function empty(tableBody, cols, message) {
  const row = element("tr");
  const cell = element("td", "empty-row", message);
  cell.colSpan = cols;
  row.appendChild(cell);
  tableBody.appendChild(row);
}
function cell(row, value, className = "") {
  const td = element("td", className, textOr(value));
  row.appendChild(td);
  return td;
}
function renderBaselines() {
  const tbody = $("baselines-body");
  tbody.replaceChildren();
  if (!state.baselines.length) {
    empty(tbody, 6, "Todavía no hay controles esperados. Registrá el primer baseline desde Admin.");
    return;
  }
  for (const item of state.baselines) {
    const row = element("tr");
    const identity = element("td");
    identity.append(element("strong", "", item.asset), element("small", "", item.control));
    row.appendChild(identity);
    cell(row, item.expected);
    cell(row, item.owner);
    cell(row, ({critical:"Crítica", high:"Alta",medium:"Media",low:"Baja"})[item.criticality] || item.criticality);
    const result = element("td");
    result.appendChild(badge(item.active ? (item.observed_status || "not_evaluated") : "disabled"));
    result.appendChild(element("small", "", item.active && item.observed_at ? fmtDate(item.observed_at) + " UTC" : "Sin observación activa"));
    row.appendChild(result);
    const actions = element("td");
    if (state.role === "admin") {
      if (item.active) {
        const observe = element("button", "button-secondary", "Observar");
        observe.type = "button";
        observe.addEventListener("click", () => {
          const form = $("observation-form");
          form.hidden = false;
          form.elements.namedItem("asset").value = item.asset;
          form.elements.namedItem("control").value = item.control;
          form.elements.namedItem("expected").value = item.expected;
          switchView("controls");
          form.scrollIntoView({behavior:"smooth", block:"nearest"});
        });
        actions.appendChild(observe);
        actions.appendChild(document.createTextNode(" "));
      }
      const toggle = element("button", "button-secondary", item.active ? "Desactivar" : "Activar");
      toggle.type = "button";
      toggle.addEventListener("click", async () => {
        toggle.disabled = true;
        try {
          await api("/api/v1/baselines/" + item.id, "PUT", {active: !item.active});
          await refresh();
          showToast("Estado del control actualizado.");
        } catch (err) {
          showToast(err.message, true);
          toggle.disabled = false;
        }
      });
      actions.appendChild(toggle);
    } else {
      actions.appendChild(element("span", "small-muted", "Solo lectura"));
    }
    row.appendChild(actions);
    tbody.appendChild(row);
  }
}
function renderObservations() {
  const tbody = $("observations-body");
  tbody.replaceChildren();
  if (!state.observations.length) {
    empty(tbody, 6, "Sin observaciones. Los resultados aparecerán cuando se registren.");
    return;
  }
  for (const item of state.observations) {
    const row = element("tr");
    cell(row, fmtDate(item.observed_at) + " UTC");
    cell(row, item.asset);
    cell(row, item.control);
    const result = element("td");
    result.appendChild(badge(item.status));
    result.appendChild(element("small", "", item.observed || "Sin valor declarado"));
    row.appendChild(result);
    cell(row, item.source);
    const evidence = element("td");
    evidence.appendChild(element("span", "", item.evidence ? item.evidence.slice(0, 200) : "Sin evidencia"));
    row.appendChild(evidence);
    tbody.appendChild(row);
  }
}
function renderTools() {
  const grid = $("tools-grid");
  grid.replaceChildren();
  for (const item of state.cases) {
    const card = element("article", "tool-card");
    const top = element("div", "tool-top");
    top.appendChild(element("span", "tool-index", item.id));
    top.appendChild(element("span", "pill pill-" + (item.status === "prototype" ? "not_evaluated" : "disabled"),
      item.status === "prototype" ? "Prototipo manual" : "Deshabilitado"));
    card.append(top, element("h2", "", item.name),
      element("div", "engine-name", item.engine),
      element("p", "", item.description));
    const meta = element("div", "tool-meta");
    meta.append(element("span", "", "Modalidad: " + item.mode),
      element("span", "", "Ejecución: no disponible"));
    card.appendChild(meta);
    grid.appendChild(card);
  }
}
function renderAudit() {
  const tbody = $("audit-body");
  tbody.replaceChildren();
  if (!state.audit.length) {
    empty(tbody, 4, "No existen acciones administrativas registradas.");
    return;
  }
  for (const item of state.audit) {
    const row = element("tr");
    cell(row, fmtDate(item.at) + " UTC");
    cell(row, item.action);
    cell(row, item.resource);
    cell(row, item.actor);
    tbody.appendChild(row);
  }
}
function renderSettings() {
  const node = $("capability-list");
  node.replaceChildren();
  const capabilities = [
    ["Autenticación", "Tokens de laboratorio", true],
    ["Roles", "Viewer / Admin", true],
    ["Inventario esperado", "Registro manual", true],
    ["Auditoría de acciones", "Rol, sin identidad individual", true],
    ["SSO corporativo", "Pendiente", false],
    ["Ejecución de motores", "No habilitada", false],
    ["Evaluaciones automáticas", "No habilitadas", false],
    ["Emisión de certificados", "No habilitada", false]
  ];
  for (const [name, value, active] of capabilities) {
    const row = element("div", "capability-item");
    row.append(element("span", "", name), element("strong", active ? "enabled" : "", value));
    node.appendChild(row);
  }
}
async function login(event) {
  event.preventDefault();
  const token = $("token-input").value.trim();
  if (token.length < 20) {
    showToast("Token inválido.", true);
    return;
  }
  state.token = token;
  try {
    const session = await api("/api/v1/session");
    if (!["admin", "viewer"].includes(session.role)) throw new Error("Rol no reconocido");
    $("token-input").value = "";
    updateSession(session.role);
    await refresh();
    showToast("Acceso de " + session.role.toUpperCase() + " habilitado.");
  } catch (err) {
    logout();
    showToast(err.message, true);
  }
}
async function createBaseline(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const payload = Object.fromEntries(new FormData(form));
  try {
    await api("/api/v1/baselines", "POST", payload);
    form.reset();
    form.hidden = true;
    await refresh();
    showToast("Control esperado registrado. Su cumplimiento no fue verificado.");
  } catch (err) {
    showToast(err.message, true);
  }
}
async function createObservation(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const payload = Object.fromEntries(new FormData(form));
  try {
    await api("/api/v1/controls", "POST", payload);
    form.reset();
    form.hidden = true;
    await refresh();
    showToast("Observación manual registrada con trazabilidad.");
  } catch (err) {
    showToast(err.message, true);
  }
}
document.querySelectorAll("[data-view]").forEach(button => {
  button.addEventListener("click", () => switchView(button.dataset.view));
});
$("login-form").addEventListener("submit", login);
$("logout-btn").addEventListener("click", logout);
$("refresh-btn").addEventListener("click", async () => {
  try { await refresh(); showToast("Datos actualizados."); }
  catch (err) { showToast(err.message, true); }
});
$("show-baseline-form").addEventListener("click", () => {
  $("baseline-form").hidden = !$("baseline-form").hidden;
});
$("cancel-baseline").addEventListener("click", () => {
  $("baseline-form").reset();
  $("baseline-form").hidden = true;
});
$("show-observation-form").addEventListener("click", () => {
  $("observation-form").hidden = !$("observation-form").hidden;
});
$("cancel-observation").addEventListener("click", () => {
  $("observation-form").reset();
  $("observation-form").hidden = true;
});
$("baseline-form").addEventListener("submit", createBaseline);
$("observation-form").addEventListener("submit", createObservation);
$("breadcrumb-current").textContent = "Acceso";
