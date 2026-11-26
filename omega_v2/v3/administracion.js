// Administración de OMEGA en v3: acceso y usuarios, auditoría, SSO de Microsoft Entra ID e inteligencia (KEV/EPSS).
let adminPermissions = [];

function adminButton(text, handler, className = "mini") {
  const button = node("button", text);
  button.type = "button";
  button.className = className;
  button.onclick = handler;
  return button;
}

async function loadAdministration(permissions) {
  adminPermissions = permissions;
  for (const block of el("ajustes").querySelectorAll("[data-perm]")) {
    block.hidden = !permissions.includes(block.dataset.perm);
  }
  await reloadAdministration();
  if (permissions.includes("ajustes")) {
    await renderSso();
    await renderIntel();
  }
}

async function reloadAdministration() {
  if (adminPermissions.includes("usuarios")) await renderUsers();
  if (adminPermissions.includes("auditoria")) await renderAudit();
}

async function renderUsers() {
  const out = el("users-body");
  try {
    const r = await api("/api/users");
    const select = el("user-role");
    select.replaceChildren(...r.roles.map(role => {
      const option = node("option", role);
      option.value = role;
      return option;
    }));
    const rows = r.users.map(u => {
      const roleSelect = node("select", "");
      roleSelect.setAttribute("aria-label", "Rol de " + u.username);
      for (const role of r.roles) {
        const option = node("option", role);
        option.value = role;
        option.selected = role === u.role;
        roleSelect.append(option);
      }
      roleSelect.onchange = () => updateUser(u.username, { role: roleSelect.value });
      const actions = node("div", "");
      actions.className = "row";
      actions.append(
        adminButton(u.active ? "Desactivar" : "Activar", () => updateUser(u.username, { active: !u.active }), "mini" + (u.active ? " danger" : "")),
        adminButton("Restablecer contraseña", () => {
          const password = window.prompt("Nueva contraseña para " + u.username + " (mínimo 12 caracteres):");
          if (password) updateUser(u.username, { password });
        }));
      return [u.username, u.display, roleSelect, (u.active ? "Activo" : "Inactivo") + (u.locked ? " · bloqueado" : ""), actions];
    });
    out.replaceChildren(rows.length ? table(["Usuario", "Nombre", "Rol", "Estado", "Acciones"], rows) : node("p", "Todavía no hay usuarios."));
  } catch (e) {
    out.replaceChildren(node("p", "No se pudieron consultar usuarios: " + e.message));
  }
}

async function updateUser(username, changes) {
  try {
    await post("/api/users/" + encodeURIComponent(username), changes);
    el("user-status").textContent = "Cambios guardados.";
  } catch (e) {
    el("user-status").textContent = e.message;
  }
  await reloadAdministration();
}

el("user-form").onsubmit = async event => {
  event.preventDefault();
  const form = event.currentTarget;
  try {
    await post("/api/users", {
      username: el("user-name").value.trim(),
      display: el("user-display").value.trim(),
      role: el("user-role").value,
      password: el("user-password").value,
    });
    el("user-status").textContent = "Usuario creado.";
    form.reset();
  } catch (e) {
    el("user-status").textContent = e.message;
  }
  await reloadAdministration();
};

async function renderAudit() {
  const out = el("audit-body");
  try {
    const r = await api("/api/audit");
    const rows = r.events.slice(0, 200).map(ev => [localTime(ev.at), ev.actor, ev.action, ev.resource, ev.detail]);
    out.replaceChildren(rows.length ? table(["Momento", "Actor", "Acción", "Recurso", "Detalle"], rows) : node("p", "Sin eventos registrados."));
  } catch (e) {
    out.replaceChildren(node("p", "No se pudo consultar la auditoría: " + e.message));
  }
}

async function renderSso() {
  try {
    const c = await api("/api/settings/sso");
    el("sso-tenant").value = c.tenant || "";
    el("sso-client").value = c.client_id || "";
    el("sso-base").value = c.redirect_base || "";
    el("sso-enabled").value = c.enabled ? "1" : "0";
    el("sso-redirect").textContent = c.redirect_uri;
    el("sso-chip").textContent = c.listo ? "ACTIVO" : (c.secret_configurado ? "CONFIGURACIÓN INCOMPLETA" : "FALTA SECRETO DEL CLIENTE");
  } catch (e) {
    el("sso-chip").textContent = "ERROR";
    el("sso-result").textContent = e.message;
  }
}

el("sso-settings").onsubmit = async event => {
  event.preventDefault();
  try {
    await post("/api/settings/sso", {
      tenant: el("sso-tenant").value.trim(),
      client_id: el("sso-client").value.trim(),
      redirect_base: el("sso-base").value.trim(),
      enabled: el("sso-enabled").value === "1",
    });
    el("sso-result").textContent = "Cambios guardados.";
  } catch (e) {
    el("sso-result").textContent = e.message;
  }
  await renderSso();
};

async function renderIntel() {
  try {
    const st = await api("/api/settings/inteligencia");
    const line = (name, x) => name + ": " + (x ? (x.ok ? "al día " + localTime(x.fetched) + " · " + x.detail : "error · " + x.detail) : "sin consultar todavía");
    el("intel-status").textContent = (st.enabled ? "Activa. " : "Desactivada. ") + line("KEV", st.kev) + " — " + line("EPSS", st.epss);
  } catch (e) {
    el("intel-status").textContent = "No se pudo consultar: " + e.message;
  }
}

el("intel-refresh").onclick = async () => {
  el("intel-status").textContent = "Consultando CISA y FIRST…";
  try {
    await post("/api/settings/inteligencia/refresh", {});
  } catch (e) {
    el("intel-status").textContent = e.message;
    return;
  }
  await renderIntel();
};

api("/api/oidc/status").then(s => { el("sso-login").hidden = !s.enabled; }).catch(() => {});
