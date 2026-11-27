// Pantalla de excepciones: riesgo aceptado con aprobador distinto, vencimiento y estado visible.
let exceptionPerm = {view: false, decide: false};
let exceptionUser = "";

function setExceptionPermissions(user) {
  exceptionUser = user.username || "";
  exceptionPerm = {view: user.permissions.includes("ver_excepciones"), decide: user.permissions.includes("aprobar_excepcion"),
                   propose: user.permissions.includes("proponer_excepcion")};
  el("exceptions-nav").hidden = !exceptionPerm.view;
}

const exceptionStates = {propuesta: "Propuesta", aprobada: "Aprobada", rechazada: "Rechazada", revocada: "Revocada"};

function exceptionStateText(item) {
  if (item.vencida) return "Vencida";
  const text = exceptionStates[item.state] || item.state;
  return item.state === "aprobada" && !item.huella ? text + " (sin huella del código)" : text;
}

function exceptionButton(text, handler) {
  const b = node("button", text);
  b.type = "button";
  b.className = "mini";
  b.onclick = handler;
  return b;
}

async function decideException(item, verb) {
  const note = (el("exceptions-note").value || "").trim();
  await post("/api/v3/exceptions/" + item.id + "/" + verb, {note});
  el("exceptions-note").value = "";
  await openExceptions();
}

async function openExceptions() {
  if (!exceptionPerm.view) return;
  const state = el("exceptions-state").value;
  const d = await api("/api/v3/exceptions" + (state ? "?state=" + encodeURIComponent(state) : ""));
  const out = el("exceptions-list");
  if (!d.items.length) {
    out.replaceChildren(node("p", "No hay excepciones" + (state ? " en este estado." : " registradas.")));
  } else {
    const rows = d.items.map(item => {
      const actions = node("td", "");
      const own = item.proposed_by === exceptionUser;
      if (exceptionPerm.decide && item.state === "propuesta") {
        if (own) actions.append(node("small", "La decide otra persona"));
        else actions.append(exceptionButton("Aprobar", () => decideException(item, "approve").catch(error)),
                            exceptionButton("Rechazar", () => decideException(item, "reject").catch(error)));
      }
      if (exceptionPerm.decide && item.vigente) actions.append(exceptionButton("Revocar", () => decideException(item, "revoke").catch(error)));
      const row = node("tr", "");
      for (const text of [item.repository_id, item.rule + (item.path ? " · " + item.path : ""), item.severity,
                          item.reason, item.expires, exceptionStateText(item),
                          item.proposed_by + (item.decided_by ? " → " + item.decided_by : "")]) row.append(node("td", text));
      row.append(actions);
      return row;
    });
    const table = node("table", "");
    const head = node("tr", "");
    for (const h of ["Repositorio", "Regla y archivo", "Severidad", "Motivo", "Vence", "Estado", "Propone → decide", ""]) head.append(node("th", h));
    table.append(node("thead", ""), node("tbody", ""));
    table.tHead.append(head);
    table.tBodies[0].append(...rows);
    out.replaceChildren(table);
  }
  el("exceptions-caps").textContent = "Plazo máximo por severidad (días): " +
    Object.entries(d.caps).map(([k, v]) => k + " " + v).join(" · ");
  el("exceptions-decide").hidden = !exceptionPerm.decide;
}

el("exceptions-state").onchange = () => openExceptions().catch(error);

// Formulario para proponer una excepción desde un hallazgo (solo repositorios del catálogo).
function exceptionForm(finding) {
  const box = node("form", "");
  box.className = "stack";
  const reason = document.createElement("textarea");
  reason.required = true; reason.minLength = 10; reason.maxLength = 1000; reason.rows = 3;
  reason.setAttribute("aria-label", "Motivo de la excepción");
  const expires = document.createElement("input");
  expires.type = "date"; expires.required = true;
  expires.setAttribute("aria-label", "Vencimiento");
  const label1 = node("label", "Motivo (10 a 1000 caracteres)"); label1.append(reason);
  const label2 = node("label", "Vence"); label2.append(expires);
  const submit = node("button", "Enviar propuesta"); submit.type = "submit";
  const msg = node("small", "");
  box.append(label1, label2, submit, msg);
  box.onsubmit = async e => {
    e.preventDefault();
    try {
      await post("/api/v3/exceptions", {repository_id: finding.repository_id, run: finding.run, reason: reason.value, expires: expires.value,
        finding: {id: finding.id, engine: finding.engine, rule: finding.rule || finding.control || "", severity: finding.severity, path: finding.path || ""}});
      msg.textContent = "Propuesta enviada. La decide otra persona desde Excepciones. Si el código de esta línea cambia, la excepción deja de valer.";
      submit.disabled = true;
    } catch (err) { msg.textContent = err.message; }
  };
  return box;
}

function exceptionAction(finding) {
  if (!exceptionPerm.propose || !finding.repository_id) return null;
  const holder = node("div", "");
  const open = exceptionButton("Proponer excepción", () => { open.remove(); holder.append(exceptionForm(finding)); });
  holder.append(open);
  return holder;
}
