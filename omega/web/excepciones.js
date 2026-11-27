// Pantalla de excepciones: riesgo aceptado con aprobador distinto, vencimiento y estado visible.
let exceptionPerm = {view: false, decide: false};
let exceptionUser = "";

function setExceptionPermissions(user) {
  exceptionUser = user.username || "";
  exceptionPerm = {view: user.permissions.includes("ver_excepciones"), decide: user.permissions.includes("aprobar_excepcion")};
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
