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
    // Quien administra entra a Ajustes por el estado de la plataforma.
    if (settingsArea === "controls") selectSettings("overview");
    await renderSso();
    await renderIntel();
    await renderCurls();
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

// Mi cuenta: verificación en dos pasos (TOTP). Las cuentas de Entra ID la gestionan en Entra.
function renderAccount(user) {
  const state = el("mfa-state");
  const body = el("mfa-body");
  body.replaceChildren();
  if (user.source !== "local") {
    state.textContent = "Tu cuenta es de Microsoft Entra ID: la verificación en dos pasos se gestiona en Entra.";
    return;
  }
  const message = text => { state.textContent = text; };
  const field = (labelText, input) => {
    const label = node("label", labelText);
    label.append(input);
    return label;
  };
  const input = (type, autocomplete) => {
    const e = document.createElement("input");
    e.type = type;
    e.autocomplete = autocomplete;
    e.required = true;
    return e;
  };
  const refresh = async () => renderAccount(await api("/api/session"));
  if (user.mfa) {
    message("La verificación en dos pasos está activa.");
    const form = document.createElement("form");
    form.className = "stack";
    const password = input("password", "current-password");
    const code = input("text", "one-time-code");
    code.maxLength = 20;
    const submit = node("button", "Desactivar verificación en dos pasos");
    form.append(field("Contraseña", password), field("Código vigente o de recuperación", code), submit);
    form.onsubmit = async event => {
      event.preventDefault();
      try {
        await post("/api/session/mfa/disable", { password: password.value, code: code.value.trim() });
        await refresh();
      } catch (e) {
        message(e.message);
      }
    };
    body.append(form);
    return;
  }
  message("La verificación en dos pasos no está activa.");
  const start = adminButton("Activar verificación en dos pasos", async () => {
    try {
      const alta = await post("/api/session/mfa/setup", {});
      const secret = node("code", alta.secret);
      const form = document.createElement("form");
      form.className = "stack";
      const code = input("text", "one-time-code");
      code.inputMode = "numeric";
      code.maxLength = 6;
      form.append(node("p", "Cargá este secreto en tu app autenticadora (tipo de clave: basada en tiempo, 6 dígitos, 30 s). También podés abrir el enlace otpauth desde el celular."),
        secret, link("Enlace otpauth", alta.otpauth), field("Código de 6 dígitos", code), node("button", "Confirmar y activar"));
      form.onsubmit = async event => {
        event.preventDefault();
        try {
          const hecho = await post("/api/session/mfa/enable", { code: code.value.trim() });
          const lista = document.createElement("ul");
          for (const c of hecho.recovery_codes) lista.append(node("li", c));
          message("Verificación activada. Guardá estos códigos de recuperación: se muestran una sola vez y cada uno sirve una vez.");
          body.replaceChildren(lista);
        } catch (e) {
          message(e.message);
        }
      };
      body.replaceChildren(form);
    } catch (e) {
      message(e.message);
    }
  }, "primary");
  body.append(start);
}

// Pruebas curl (docs/curls-adhoc-diseno.md): un paso por prueba desde la pantalla; los de varios pasos se cargan por API.
const CURL_CONDICIONES = {
  estado_igual: { texto: "El estado HTTP es", campos: ["valor"], ejemplo: "200" },
  estado_clase: { texto: "El estado HTTP es de la clase", campos: ["valor"], ejemplo: "2xx" },
  cabecera_presente: { texto: "Existe la cabecera", campos: ["nombre"], ejemplo: "Strict-Transport-Security" },
  cabecera_contiene: { texto: "La cabecera contiene", campos: ["nombre", "valor"], ejemplo: "max-age" },
  cuerpo_contiene: { texto: "El cuerpo contiene", campos: ["valor"], ejemplo: "ok" },
  cuerpo_no_contiene: { texto: "El cuerpo no contiene", campos: ["valor"], ejemplo: "error" },
  cuerpo_regex: { texto: "El cuerpo coincide con la regex", campos: ["valor"], ejemplo: "^\\{.*\\}$" },
  json_igual: { texto: "El campo JSON (ruta) es igual a", campos: ["nombre", "valor"], ejemplo: "$.estado", valor: '200, "texto", true o null' },
  tiempo_maximo: { texto: "Responde en menos de (ms)", campos: ["valor"], ejemplo: "1000" },
};
let curlEditando = null;
let curlIdPaso = "paso1";
let curlValoresPorDefecto = {};
const curlUltimo = {};  // id de prueba -> último resultado (1 o 0) de esta sesión
const CURL_EJEMPLO = { version: 1, nombre: "Ejemplo: example.com responde", hosts_permitidos: ["example.com"], severidad: "info",
  pasos: [{ id: "paso1", curl: "curl -sS https://example.com/", criterio: { tipo: "cuerpo", regex: "Example Domain" } }] };

// Variables ${nombre} del curl (sin ${SECRETO:...}); «repo» la completa OMEGA.
function curlVariables(texto) {
  return [...new Set([...texto.matchAll(/\$\{([a-z][a-z0-9_]{0,31})\}/g)].map(m => m[1]))];
}

function curlRenderVariables() {
  for (const i of el("curl-vars").querySelectorAll("input")) curlValoresPorDefecto[i.dataset.variable] = i.value;
  const campos = curlVariables(el("curl-text").value).filter(n => n !== "repo").map(nombre => {
    const label = node("label", "Valor por defecto de ${" + nombre + "} (opcional)");
    const entrada = node("input", "");
    entrada.dataset.variable = nombre;
    entrada.maxLength = 1000;
    entrada.value = curlValoresPorDefecto[nombre] || "";
    label.append(entrada);
    return label;
  });
  el("curl-vars").replaceChildren(...campos);
}

// El valor de «igual» es JSON (200, "texto", true, null) para que editar y guardar no cambie su tipo.
function curlValorJson(texto) {
  try {
    return JSON.parse(texto);
  } catch (e) {
    return texto;
  }
}

function curlCriterio(tipo, nombre, valor) {
  const n = Number(valor);
  switch (tipo) {
    case "estado_igual": return { tipo: "estado", igual: n };
    case "estado_clase": return { tipo: "estado", clase: valor.trim() };
    case "cabecera_presente": return { tipo: "cabecera_presente", nombre: nombre.trim() };
    case "cabecera_contiene": return { tipo: "cabecera_valor", nombre: nombre.trim(), contiene: valor };
    case "cuerpo_contiene": return { tipo: "cuerpo", contiene: valor };
    case "cuerpo_no_contiene": return { tipo: "cuerpo", contiene: valor, negar: true };
    case "cuerpo_regex": return { tipo: "cuerpo", regex: valor };
    case "json_igual": return { tipo: "json", ruta: nombre.trim(), igual: curlValorJson(valor) };
    default: return { tipo: "tiempo_maximo", ms: n };
  }
}

// Inversa de curlCriterio: null si la condición no es de las que arma la pantalla (se edita por API).
function curlCondicion(c) {
  const claves = Object.keys(c);
  const es = (...ks) => claves.length === ks.length && ks.every(k => k in c);
  if (c.tipo === "estado" && es("tipo", "igual")) return ["estado_igual", "", String(c.igual)];
  if (c.tipo === "estado" && es("tipo", "clase") && typeof c.clase === "string") return ["estado_clase", "", c.clase];
  if (c.tipo === "cabecera_presente" && es("tipo", "nombre")) return ["cabecera_presente", c.nombre, ""];
  if (c.tipo === "cabecera_valor" && es("tipo", "nombre", "contiene")) return ["cabecera_contiene", c.nombre, c.contiene];
  if (c.tipo === "cuerpo" && es("tipo", "contiene")) return ["cuerpo_contiene", "", c.contiene];
  if (c.tipo === "cuerpo" && es("tipo", "contiene", "negar") && c.negar === true) return ["cuerpo_no_contiene", "", c.contiene];
  if (c.tipo === "cuerpo" && es("tipo", "regex")) return ["cuerpo_regex", "", c.regex];
  if (c.tipo === "json" && es("tipo", "ruta", "igual")) return ["json_igual", c.ruta, JSON.stringify(c.igual)];
  if (c.tipo === "tiempo_maximo" && es("tipo", "ms")) return ["tiempo_maximo", "", String(c.ms)];
  return null;
}

function curlFilaCondicion(tipo = "estado_igual", nombre = "", valor = "") {
  const fila = node("div", "");
  fila.className = "row";
  const select = node("select", "");
  select.setAttribute("aria-label", "Tipo de condición");
  for (const [clave, d] of Object.entries(CURL_CONDICIONES)) {
    const option = node("option", d.texto);
    option.value = clave;
    option.selected = clave === tipo;
    select.append(option);
  }
  const campoNombre = node("input", "");
  campoNombre.setAttribute("aria-label", "Nombre o ruta");
  campoNombre.maxLength = 200;
  campoNombre.value = nombre;
  const campoValor = node("input", "");
  campoValor.setAttribute("aria-label", "Valor");
  campoValor.maxLength = 500;
  campoValor.value = valor;
  const ajustar = () => {
    const d = CURL_CONDICIONES[select.value];
    campoNombre.hidden = !d.campos.includes("nombre");
    campoValor.hidden = !d.campos.includes("valor");
    campoNombre.placeholder = select.value === "json_igual" ? "$.estado" : "Nombre de la cabecera";
    campoValor.placeholder = d.valor || (d.campos.includes("nombre") ? "Valor" : d.ejemplo);
  };
  select.onchange = ajustar;
  ajustar();
  const quitar = adminButton("Quitar", () => { fila.remove(); }, "mini danger");
  fila.append(select, campoNombre, campoValor, quitar);
  fila.dataset.curlFila = "1";
  fila.leer = () => curlCriterio(select.value, campoNombre.value, campoValor.value);
  return fila;
}

function curlLineas(texto) {
  return texto.split("\n").map(l => l.trim()).filter(Boolean);
}

function curlLimpiarFormulario() {
  curlEditando = null;
  curlIdPaso = "paso1";
  el("curl-form-title").textContent = "Agregar nueva";
  el("curl-name").value = "";
  el("curl-text").value = "";
  el("curl-regex").value = "";
  curlValoresPorDefecto = {};
  curlRenderVariables();
  el("curl-severity").value = "media";
  el("curl-test-hosts").value = "";
  el("curl-analysis").replaceChildren();
  el("curl-form-result").textContent = "";
  el("curl-cancel").hidden = true;
  el("curl-conditions").replaceChildren();
}

async function renderCurls() {
  const repos = (typeof catalogData === "undefined" || !catalogData ? [] : catalogData.nodes).filter(n => n.kind === "repository");
  const select = el("curl-repo");
  const actual = select.value;
  select.replaceChildren(...repos.map(r => {
    const option = node("option", fullName(r.id));
    option.value = r.id;
    option.selected = r.id === actual;
    return option;
  }));
  try {
    el("curl-hosts").value = (await api("/api/curls/ajustes")).hosts_permitidos.join("\n");
  } catch (e) {
    el("curl-hosts-result").textContent = e.message;
  }
  if (!curlEditando && !el("curl-name").value && !el("curl-text").value) curlLimpiarFormulario();
  await renderCurlLista();
}

async function renderCurlLista() {
  const salida = el("curl-list");
  if (!el("curl-repo").value) {
    salida.replaceChildren(node("p", "Primero creá un repositorio en el catálogo."));
    return;
  }
  try {
    const r = await api("/api/objetos/" + el("curl-repo").value + "/curls");
    const filas = r.pruebas.map(p => {
      const acciones = node("div", "");
      acciones.className = "row";
      const editable = p.prueba.pasos.length === 1 && curlEditable(p.prueba.pasos[0]);
      acciones.append(
        adminButton("Ejecutar", () => ejecutarCurl(p)),
        ...(editable ? [adminButton("Editar", () => editarCurl(p))] : []),
        adminButton("Borrar", () => borrarCurl(p), "mini danger"));
      const vars = Object.keys(p.prueba.variables || {});
      const resultado = p.id in curlUltimo ? (curlUltimo[p.id] ? "1 (bien)" : "0 (mal)") : "—";
      return [p.prueba.nombre, vars.length ? vars.join(", ") : "—", resultado, acciones];
    });
    salida.replaceChildren(filas.length ? table(["Prueba", "Variables", "Último resultado", "Acciones"], filas)
      : node("p", "Este repositorio todavía no tiene pruebas curl."));
  } catch (e) {
    salida.replaceChildren(node("p", e.message));
  }
}

function curlEditable(paso) {
  const c = paso.criterio;
  const combinada = c?.tipo === "todas";
  // El editor arma `todas` con solo `de`: negar, descripcion u otra clave se perderían al guardar.
  if (combinada && !(Object.keys(c).length === 2 && Array.isArray(c.de))) return false;
  const lista = !c ? [] : combinada ? c.de : [c];
  return !paso.extraer?.length && !paso.limpieza && Object.keys(paso).every(k => ["id", "curl", "criterio", "continuar_si_falla"].includes(k)) &&
    (paso.continuar_si_falla ?? "omitir") === "omitir" && lista.every(x => curlCondicion(x));
}

function editarCurl(p) {
  curlEditando = p.id;
  const paso = p.prueba.pasos[0];
  curlIdPaso = paso.id;
  const c = paso.criterio;
  const lista = !c ? [] : c.tipo === "todas" ? c.de : [c];
  el("curl-form-title").textContent = "Editar prueba · revisión " + p.revision;
  el("curl-name").value = p.prueba.nombre;
  el("curl-severity").value = p.prueba.severidad || "media";
  el("curl-test-hosts").value = p.prueba.hosts_permitidos.join("\n");
  el("curl-text").value = paso.curl;
  const regex = lista.find(x => x.tipo === "cuerpo" && Object.keys(x).length === 2 && "regex" in x);
  el("curl-regex").value = regex ? regex.regex : "";
  curlValoresPorDefecto = { ...(p.prueba.variables || {}) };
  curlRenderVariables();
  el("curl-analysis").replaceChildren();
  el("curl-form-result").textContent = "";
  el("curl-cancel").hidden = false;
  el("curl-conditions").replaceChildren(...lista.filter(x => x !== regex).map(x => curlFilaCondicion(...curlCondicion(x))));
  el("curl-form").scrollIntoView();
}

async function borrarCurl(p) {
  if (!window.confirm("¿Borrar la prueba «" + p.prueba.nombre + "»? Las revisiones anteriores quedan en el historial.")) return;
  try {
    await post("/api/objetos/" + el("curl-repo").value + "/curls/" + p.id + "/borrar", {});
    if (curlEditando === p.id) curlLimpiarFormulario();
    await renderCurlLista();
  } catch (e) {
    el("curl-run-result").textContent = e.message;
  }
}

async function ejecutarCurl(p) {
  const valores = {};
  for (const [nombre, defecto] of Object.entries(p.prueba.variables || {})) {
    if (nombre === "repo") continue;
    const dado = window.prompt("Valor de ${" + nombre + "} para «" + p.prueba.nombre + "»", defecto);
    if (dado === null) return;
    valores[nombre] = dado;
  }
  el("curl-run-result").textContent = "Ejecutando «" + p.prueba.nombre + "»…";
  const salida = el("curl-run");
  salida.replaceChildren();
  try {
    const r = await post("/api/objetos/" + el("curl-repo").value + "/curls/" + p.id + "/ejecutar", { variables: valores });
    curlUltimo[p.id] = r.resultado;
    el("curl-run-result").textContent = "«" + p.prueba.nombre + "»: resultado " + r.resultado + (r.resultado ? " (bien)" : " (mal)") +
      " · " + r.estado.replace("_", " ");
    renderCurlLista();
    const avisos = r.advertencias.map(a => node("p", a));
    const filas = r.pasos.map(x => {
      const aserciones = node("ul", "");
      for (const a of (x.aserciones?.hijos?.length ? x.aserciones.hijos : x.aserciones ? [x.aserciones] : [])) {
        aserciones.append(node("li", (a.cumplida ? "Cumple · " : "No cumple · ") + a.descripcion +
          (a.cumplida ? "" : " (esperado: " + a.esperado + ", obtenido: " + a.obtenido + ")")));
      }
      return [x.id, x.estado, x.http_estado === null ? "—" : String(x.http_estado), x.duracion_ms + " ms", x.motivo || "", aserciones];
    });
    salida.replaceChildren(...avisos, ...(filas.length ? [table(["Paso", "Estado", "HTTP", "Tiempo", "Motivo", "Condiciones"], filas)] : []));
  } catch (e) {
    el("curl-run-result").textContent = e.message;
  }
}

el("curl-hosts-form").onsubmit = async event => {
  event.preventDefault();
  try {
    const r = await post("/api/curls/ajustes", { hosts_permitidos: curlLineas(el("curl-hosts").value) });
    el("curl-hosts").value = r.hosts_permitidos.join("\n");
    el("curl-hosts-result").textContent = "Guardado. Hosts permitidos: " + (r.hosts_permitidos.length || "ninguno");
  } catch (e) {
    el("curl-hosts-result").textContent = e.message;
  }
};

el("curl-repo").onchange = renderCurlLista;
el("curl-text").addEventListener("input", curlRenderVariables);
// Crea la prueba de ejemplo; si example.com no está entre los hosts permitidos, lo agrega (el botón lo dice).
el("curl-example").onclick = async () => {
  try {
    const { hosts_permitidos } = await api("/api/curls/ajustes");
    if (!hosts_permitidos.includes("example.com")) {
      if (!window.confirm("Para crear el ejemplo hay que permitir el host example.com en todas las pruebas. ¿Lo agrego?")) return;
      const r = await post("/api/curls/ajustes", { hosts_permitidos: [...hosts_permitidos, "example.com"] });
      el("curl-hosts").value = r.hosts_permitidos.join("\n");
    }
    await post("/api/objetos/" + el("curl-repo").value + "/curls", { prueba: CURL_EJEMPLO });
    await renderCurlLista();
  } catch (e) {
    el("curl-run-result").textContent = e.message;
  }
};
el("curl-add-condition").onclick = () => el("curl-conditions").append(curlFilaCondicion());
el("curl-cancel").onclick = curlLimpiarFormulario;
document.querySelector('#settings-sections [data-area="curls"]').addEventListener("click", () => { renderCurls(); });

el("curl-analyze").onclick = async () => {
  const salida = el("curl-analysis");
  salida.replaceChildren();
  try {
    const r = await post("/api/curls/analizar", { texto: el("curl-text").value });
    if (r.error) {
      salida.append(node("p", "No se puede usar este curl: " + r.error.mensaje));
      return;
    }
    if (r.secretos_a_cargar.length && r.curl_tapado) {
      el("curl-text").value = r.curl_tapado;  // el valor en claro no se queda en la pantalla
      salida.append(node("p", "Se reemplazaron las credenciales por marcas ${SECRETO:nombre}: " +
        r.secretos_a_cargar.map(s => s.nombre + " (" + s.origen + ")").join(", ") + "."));
    }
    for (const a of r.advertencias) salida.append(node("p", "Aviso · " + a.opcion + ": " + a.mensaje));
    for (const p of r.pedidos) salida.append(node("p", "Pedido: " + p.metodo + " " + p.url));
  } catch (e) {
    salida.append(node("p", e.message));
  }
};

el("curl-form").onsubmit = async event => {
  event.preventDefault();
  const condiciones = [...el("curl-conditions").querySelectorAll("[data-curl-fila]")].map(f => f.leer());
  const regex = el("curl-regex").value;
  if (regex) condiciones.unshift({ tipo: "cuerpo", regex });
  if (!condiciones.length) {
    el("curl-form-result").textContent = "Escribí la regex que tiene que aparecer en la respuesta.";
    return;
  }
  const paso = { id: curlIdPaso, curl: el("curl-text").value };
  paso.criterio = condiciones.length === 1 ? condiciones[0] : { tipo: "todas", de: condiciones };
  curlRenderVariables();
  const variables = {};
  for (const nombre of curlVariables(paso.curl)) variables[nombre] = nombre === "repo" ? "" : (curlValoresPorDefecto[nombre] || "");
  let hosts = curlLineas(el("curl-test-hosts").value);
  if (!hosts.length) hosts = [...new Set([...paso.curl.matchAll(/https?:\/\/([^\/\s'"?#]+)/g)].map(m => m[1].toLowerCase()))];
  const prueba = { version: 1, nombre: el("curl-name").value.trim(), severidad: el("curl-severity").value,
    hosts_permitidos: hosts, pasos: [paso] };
  if (Object.keys(variables).length) prueba.variables = variables;
  const base = "/api/objetos/" + el("curl-repo").value + "/curls";
  try {
    await post(curlEditando ? base + "/" + curlEditando : base, { prueba });
    curlLimpiarFormulario();
    el("curl-form-result").textContent = "Prueba guardada.";
    await renderCurlLista();
  } catch (e) {
    el("curl-form-result").textContent = e.message;
  }
};

// Estado de la plataforma: una fila por tema, con su estado y el botón que lleva al ajuste.
async function renderPlatformStatus() {
  const out = el("platform-status-body");
  const pide = (permiso, ruta) => adminPermissions.includes(permiso) ? api(ruta) : Promise.reject(new Error("sin permiso"));
  const [users, sso, dojo, intel, storage, audit] = await Promise.allSettled([
    pide("usuarios", "/api/users"), pide("ajustes", "/api/settings/sso"), pide("ajustes", "/api/settings/defectdojo"),
    pide("ajustes", "/api/settings/inteligencia"), pide("ajustes", "/api/settings/almacenamiento"), pide("auditoria", "/api/audit"),
  ]).then(r => r.map(x => x.status === "fulfilled" ? x.value : null));
  const filas = [];
  const fila = (tema, ok, estado, area, accion) => filas.push({ tema, ok, estado, area, accion });
  if (users) {
    const activos = users.users.filter(u => u.active !== false);
    const admins = activos.filter(u => u.role === "admin").length;
    fila("Usuarios", admins > 0, activos.length + (activos.length === 1 ? " activo" : " activos") + " · " + admins + (admins === 1 ? " administrador" : " administradores"), "access", "Gestionar");
  }
  if (sso) fila("Inicio de sesión con Entra ID", sso.listo, sso.listo ? "Activo" : sso.secret_configurado ? "Configuración incompleta" : "No configurado", "sso", "Configurar");
  if (dojo) {
    const listo = dojo.token_configurado && dojo.url && dojo.mode !== "desactivado";
    fila("DefectDojo", listo, !dojo.token_configurado ? "Falta el token" : !dojo.url ? "Falta la URL" : dojo.mode === "desactivado" ? "Envío desactivado" : "Envío " + dojo.mode, "integrations", "Configurar");
  }
  if (intel) {
    const kev = intel.kev;
    fila("KEV y EPSS", intel.enabled && kev?.ok, !intel.enabled ? "Desactivado" : !kev ? "Nunca consultado" : kev.ok ? "Al día · " + localTime(kev.fetched) : "Error en la última consulta", "integrations", "Revisar");
  }
  if (storage) {
    const lote = storage.lote_offline;
    const fechaLote = lote && Number.isFinite(Date.parse(lote.fecha));
    fila("Bases SCA (Trivy, Grype, OSV)", !!fechaLote, fechaLote ? "Lote del " + localTime(lote.fecha) : "Sin fecha de lote confirmada", "service", "Ver");
    fila("Almacenamiento de fuentes", !storage.vencidas_archivos, storage.archivos + " fuentes · " + tamano(storage.bytes) + " · retención " + storage.dias_retencion + " días" + (storage.vencidas_archivos ? " · " + storage.vencidas_archivos + " vencidas" : ""), "service", "Ajustar");
  }
  if (audit) {
    const ultimo = audit.events[0];
    fila("Auditoría", true, ultimo ? "Último evento " + localTime(ultimo.at) : "Sin eventos", "audit", "Ver");
  }
  filas.sort((a, b) => Number(a.ok) - Number(b.ok));
  const pendientes = filas.filter(f => !f.ok).length;
  const resumen = node("p", pendientes ? pendientes + (pendientes === 1 ? " tema necesita atención." : " temas necesitan atención.") : "Todo configurado.");
  const rows = filas.map(f => {
    const chip = node("span", f.ok ? "Listo" : "Falta");
    chip.className = "run-badge";
    chip.dataset.state = f.ok ? "succeeded" : "partial";
    const estado = node("span", "");
    estado.append(chip, " " + f.estado);
    return [f.tema, estado, adminButton(f.accion, () => selectSettings(f.area))];
  });
  out.replaceChildren(resumen, table(["Tema", "Estado", ""], rows));
}
