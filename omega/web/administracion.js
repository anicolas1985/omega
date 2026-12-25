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
  if (permissions.includes("catalogo")) renderCatalogAdmin();
  if (permissions.includes("ajustes")) {
    // Quien administra entra a Ajustes por el estado de la plataforma, salvo que ya haya elegido una sección.
    if (!settingsChosen) selectSettings("overview");
    await renderSso();
    await renderVault();
    await renderIntel();
    await renderCurls();
    await renderImages();
    await renderPromotion();
  }
}

async function renderImages() {
  const out = el("images-body");
  try {
    const r = await api("/api/admin/imagenes");
    el("gitops-status").textContent = "Entorno " + r.entorno + " · rama Git " + (r.entorno === "desa" ? "desa" : "main") + " · versión " + (r.release || "sin dato");
    const cosign = { verificada: "Cosign OK", firma_invalida: "Firma inválida", sin_verificar: "Sin verificar" };
    el("gitops-status").textContent += r.cosign_verificado_en ? " · firmas verificadas por CI el " + localTime(r.cosign_verificado_en) : " · sin verificación de firmas en esta construcción";
    out.replaceChildren(table(["Motor", "Imagen", "Digest", "Cosign"], r.images.map(i => [i.motor, i.image.split("@")[0], i.image.split("@")[1] || "sin digest", Object.assign(node("span", cosign[i.cosign] || i.cosign), { className: "chip " + (i.cosign === "verificada" ? "estado-validado" : "estado-no_determinado") })])));
  } catch (e) {
    out.replaceChildren(node("p", "No se pudieron consultar las imágenes: " + e.message));
  }
}

el("opa-sim").onsubmit = async event => {
  event.preventDefault();
  const headers = el("opa-headers").value.split("\n").filter(l => l.includes(":"))
    .map(l => ({ name: l.slice(0, l.indexOf(":")).trim(), value: l.slice(l.indexOf(":") + 1).trim() }));
  try {
    const r = await post("/api/opa/simular", { url: el("opa-url").value.trim(), headers, timeout_s: Number(el("opa-timeout").value) });
    el("opa-result").textContent = r.exit_code === 0 ? "Pasa: el pedido cumple la política." :
      (r.exit_code === 2 ? "Violación: " : "Error técnico: ") + r.deny.join(" · ");
  } catch (e) {
    el("opa-result").textContent = e.message;
  }
};

async function renderPromotion() {
  const out = el("promo-body");
  try {
    const r = await api("/api/admin/promocion");
    el("promo-abrir").hidden = !r.configurada;
    if (!r.configurada) return out.replaceChildren(node("p", "Sin configurar: definí OMEGA_PROMOCION_REPO y OMEGA_PROMOCION_ALIAS (token de GitHub en la bóveda)."));
    out.replaceChildren(r.prs.length ? table(["PR", "Título", "Autor", "Abierto"], r.prs.map(pr => [
      Object.assign(node("a", "#" + pr.number + (pr.draft ? " (borrador)" : "")), { href: pr.url, target: "_blank", rel: "noopener" }),
      pr.title, pr.author, localTime(pr.created)])) : node("p", "No hay PR abiertos de " + r.desde + " hacia " + r.hacia + " en " + r.repo + "."));
  } catch (e) {
    out.replaceChildren(node("p", "No se pudo consultar la promoción: " + e.message));
  }
}

el("promo-abrir").onclick = async () => {
  try {
    const r = await post("/api/admin/promocion", {});
    el("promo-result").textContent = (r.creado ? "PR abierto: #" : "Ya había un PR abierto: #") + r.pr.number;
    await renderPromotion();
  } catch (e) {
    el("promo-result").textContent = e.message;
  }
};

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
        adminButton("Restablecer contraseña", async () => {
          const password = await pedir({
            titulo: "Restablecer contraseña", etiqueta: "Nueva contraseña para " + u.username, tipo: "password",
            ayuda: "Mínimo 12 caracteres.", boton: "Restablecer", recortar: false,
            validar: v => v.length < 12 ? "La contraseña necesita al menos 12 caracteres." : ""
          });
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
    // Los eventos de la bóveda traen {action, alias, env} (especificación v1, §4): se muestran en columnas.
    const rows = r.events.slice(0, 200).map(ev => {
      let b = null;
      if (ev.action.startsWith("boveda.")) try { b = JSON.parse(ev.detail); } catch { b = null; }
      return [localTime(ev.at), ev.actor, b?.action || ev.action, b?.alias || ev.resource, b?.env || r.env, b ? "" : ev.detail];
    });
    out.replaceChildren(rows.length ? table(["Momento", "Actor", "Acción", "Recurso o alias", "Entorno", "Detalle"], rows) : node("p", "Sin eventos registrados."));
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

// Pruebas curl (docs/curls-adhoc-diseno.md): una prueba por fila. «Editar» abre el formulario de esa prueba con sus pasos y
// su verificación (condiciones que se cumplen todas); el JSON completo queda como opción avanzada.
const CURL_CONDICIONES = {
  estado_igual: { texto: "El estado HTTP es", campos: ["valor"], ejemplo: "200" },
  estado_en: { texto: "El estado HTTP es uno de", campos: ["valor"], ejemplo: "200, 201" },
  estado_clase: { texto: "El estado HTTP es de la clase", campos: ["valor"], ejemplo: "2xx" },
  cabecera_presente: { texto: "Existe la cabecera", campos: ["nombre"], ejemplo: "Strict-Transport-Security" },
  cabecera_igual: { texto: "La cabecera es igual a", campos: ["nombre", "valor"], ejemplo: "Content-Type" },
  cabecera_contiene: { texto: "La cabecera contiene", campos: ["nombre", "valor"], ejemplo: "max-age" },
  cuerpo_contiene: { texto: "El cuerpo contiene", campos: ["valor"], ejemplo: "ok" },
  cuerpo_no_contiene: { texto: "El cuerpo no contiene", campos: ["valor"], ejemplo: "error" },
  cuerpo_regex: { texto: "El cuerpo coincide con la regex", campos: ["valor"], ejemplo: "^\\{.*\\}$" },
  json_igual: { texto: "El campo JSON (ruta) es igual a", campos: ["nombre", "valor"], ejemplo: "$.estado", valor: '200, "texto", true o null' },
  json_distinto: { texto: "El campo JSON (ruta) es distinto de", campos: ["nombre", "valor"], ejemplo: "$.estado", valor: '200, "texto", true o null' },
  json_contiene: { texto: "El campo JSON (ruta) contiene", campos: ["nombre", "valor"], ejemplo: "$.items[0].nombre", valor: '"texto" o un elemento de la lista' },
  json_existe: { texto: "Existe el campo JSON (ruta)", campos: ["nombre"], ejemplo: "$.edition" },
  json_mayor: { texto: "El campo JSON (ruta) es mayor que", campos: ["nombre", "valor"], ejemplo: "$.total", valor: "0" },
  json_lista_mayor: { texto: "La lista JSON (ruta) tiene más de", campos: ["nombre", "valor"], ejemplo: "$.components", valor: "0 elementos" },
  tiempo_maximo: { texto: "Responde en menos de (ms)", campos: ["valor"], ejemplo: "1000" },
};
const CURL_EXTRACCIONES = { json: "Campo JSON (ruta)", regex: "Regex sobre el cuerpo", cabecera: "Cabecera", cookie: "Cookie" };
const CURL_PROPIAS_EDITOR = ["version", "nombre", "descripcion", "hosts_permitidos", "severidad", "bloqueante", "error_cuenta_incumplimiento", "pasos"];
let curlEditando = null;
let curlJson = false;
let curlExtras = {};  // lo que la prueba trae y el formulario no muestra (variables fijas, TLS inseguro...): se conserva al guardar
let curlTodas = [];
let curlUltimoCampo = null;  // el último campo del formulario con foco (URL, headers, cuerpo, curl, condiciones): ahí se inserta la variable elegida
let curlValores = {};  // variable del sistema -> valor de ejemplo del último escaneo del repositorio elegido (null si todavía no se conoce)
let curlNombresCatalogo = ["repo", "componente", "producto", "institucion"];
const CURL_DEL_CATALOGO = { repo: "Nombre del repositorio", componente: "Nombre del componente", producto: "Nombre del producto", institucion: "Nombre de la institución" };
const CURL_DEL_ESCANEO = {
  url: "URL del repositorio, sin credenciales", ruta: "Ruta del repositorio en esa URL (grupo/proyecto)", rama: "Rama escaneada (master, develop...)",
  commit: "Commit escaneado", lenguaje: "Lenguaje principal detectado", lenguaje_sonar: "Lenguaje detectado, con la clave de SonarQube (py, js, cs…)",
  evaluacion: "Id de la evaluación", fecha: "Fecha de la evaluación (AAAA-MM-DD)",
};
const CURL_DEL_SISTEMA = { ...CURL_DEL_CATALOGO, ...CURL_DEL_ESCANEO };
let curlSecretos = [];
// Un renderCurls tardío (arranque, cambio de sección) no pisa lo que la persona ya escribió en los hosts sin guardar.
let curlHostsEditado = false;
function curlHostsMostrar(hosts) {
  el("curl-hosts").value = hosts.join("\n");
  curlHostsEditado = false;
}
el("curl-hosts").addEventListener("input", () => { curlHostsEditado = true; });
const curlUltimo = {};  // id de prueba -> último resultado (1 o 0) de esta sesión
const CURL_EJEMPLO = { version: 1, nombre: "Ejemplo: example.com responde", hosts_permitidos: ["example.com"], severidad: "baja",
  pasos: [{ id: "paso1", curl: "curl -sS https://example.com/", criterio: { tipo: "cuerpo", regex: "Example Domain" } }] };
const CURL_MAX_POR_NODO = 50; // igual que MAX_PRUEBAS_POR_OBJETO en omega/curls/almacen.py
const CURL_SEVERIDAD = { critica: "Crítica", alta: "Alta", media: "Media", baja: "Baja", info: "Informativa" };

function curlLlenarInsertar() {
  const select = el("curl-insert");
  const primera = node("option", "Elegí una variable para agregarla al curl…");
  primera.value = "";
  const grupo = (titulo, nombres) => {
    const g = document.createElement("optgroup");
    g.label = titulo;
    for (const n of nombres) {
      const o = node("option", "${" + n + "}" + (CURL_DEL_SISTEMA[n] ? " · " + CURL_DEL_SISTEMA[n] : ""));
      o.value = n;
      g.append(o);
    }
    return g;
  };
  const boveda = document.createElement("optgroup");
  boveda.label = "De la bóveda (secretos)";
  for (const alias of curlSecretos) {
    const o = node("option", "${SECRETO:" + alias + "}");
    o.value = "secreto:" + alias;
    boveda.append(o);
  }
  if (!curlSecretos.length) {
    const vacio = node("option", "No hay secretos habilitados para cURL en la bóveda");
    vacio.disabled = true;
    boveda.append(vacio);
  }
  select.replaceChildren(primera, grupo("Del catálogo", Object.keys(CURL_DEL_CATALOGO)), grupo("Del escaneo", Object.keys(CURL_DEL_ESCANEO)), boveda);
}

// Inserta ${nombre} o ${SECRETO:alias} en la posición del cursor del último campo enfocado y avisa con `input` para que todo se sincronice.
function curlInsertar(marca) {
  const campo = curlUltimoCampo && curlUltimoCampo.isConnected && !curlUltimoCampo.disabled ? curlUltimoCampo
    : el("curl-pasos").querySelector("[data-curl-url]:not(:disabled), [data-curl-insertable]:not(:disabled)");
  if (!campo) return;
  const ini = campo.selectionStart ?? campo.value.length, fin = campo.selectionEnd ?? ini;
  campo.value = campo.value.slice(0, ini) + marca + campo.value.slice(fin);
  campo.focus();
  campo.selectionStart = campo.selectionEnd = ini + marca.length;
  campo.dispatchEvent(new Event("input", { bubbles: true }));
  curlUltimoCampo = campo;
}

el("curl-insert").onchange = () => {
  const nombre = el("curl-insert").value;
  el("curl-insert").value = "";
  if (nombre) curlInsertar(nombre.startsWith("secreto:") ? "${SECRETO:" + nombre.slice(8) + "}" : "${" + nombre + "}");
};
el("curl-form").addEventListener("focusin", e => { if (e.target.dataset && e.target.dataset.curlInsertable) curlUltimoCampo = e.target; });

// Separa un comando curl en método, URL, headers, cuerpo y timeout, y lo vuelve a armar. Devuelve null si no se puede
// hacerlo con seguridad (comillas sin cerrar, pipes, sustituciones, opciones que no tienen campo): entonces solo se edita el curl.
function curlTokenizar(texto) {
  const tokens = [], n = texto.length;
  let actual = null, i = 0;
  while (i < n) {
    const c = texto[i];
    if (c === "'") {
      const f = texto.indexOf("'", i + 1);
      if (f < 0) return null;
      actual = (actual ?? "") + texto.slice(i + 1, f);
      i = f + 1;
    } else if (c === '"') {
      let j = i + 1, s = "";
      while (j < n && texto[j] !== '"') {
        if (texto[j] === "\\" && j + 1 < n && '"\\$`'.includes(texto[j + 1])) { s += texto[j + 1]; j += 2; }
        else if (texto[j] === "\\" && texto[j + 1] === "\n") j += 2;
        else if (texto[j] === "`" || (texto[j] === "$" && texto[j + 1] === "(")) return null;
        else s += texto[j++];
      }
      if (j >= n) return null;
      actual = (actual ?? "") + s;
      i = j + 1;
    } else if (c === "\\") {
      if (i + 1 >= n) return null;
      if (texto[i + 1] === "\n") i += 2;
      else if (texto[i + 1] === "\r" && texto[i + 2] === "\n") i += 3;
      else { actual = (actual ?? "") + texto[i + 1]; i += 2; }
    } else if (/\s/.test(c)) {
      if (actual !== null) tokens.push(actual);
      actual = null;
      i++;
    } else if ("|;&<>`".includes(c) || (c === "$" && "('\"".includes(texto[i + 1] ?? ""))) {
      return null;
    } else {
      actual = (actual ?? "") + c;
      i++;
    }
  }
  if (actual !== null) tokens.push(actual);
  return tokens;
}

const CURL_FLAGS_SUELTOS = new Set(["--silent", "--show-error", "--location", "--insecure", "--include", "--fail", "--compressed", "--verbose", "--globoff", "--http1.1"]);
function curlParsear(texto) {
  const t = curlTokenizar(texto.trim());
  if (!t || t[0] !== "curl") return null;
  const r = { metodo: "", url: "", headers: [], cuerpo: null, datoFlag: "-d", timeout: "", flags: [] };
  for (let i = 1; i < t.length; i++) {
    const a = t[i];
    const valor = () => (i + 1 < t.length ? t[++i] : undefined);
    let v;
    if (a === "-X" || a === "--request") { v = valor(); if (v === undefined || r.metodo) return null; r.metodo = v; }
    else if (a === "-H" || a === "--header") { v = valor(); if (v === undefined) return null; r.headers.push(v); }
    else if (["-d", "--data", "--data-raw", "--data-binary"].includes(a)) { v = valor(); if (v === undefined || r.cuerpo !== null) return null; r.cuerpo = v; r.datoFlag = a; }
    else if (a === "-m" || a === "--max-time") { v = valor(); if (v === undefined || r.timeout) return null; r.timeout = v; }
    else if (a === "--url") { v = valor(); if (v === undefined || r.url) return null; r.url = v; }
    else if (/^-[sSLkifv]+$/.test(a) || CURL_FLAGS_SUELTOS.has(a)) r.flags.push(a);
    else if (a.startsWith("-")) return null;
    else { if (r.url) return null; r.url = a; }
  }
  return r.url ? r : null;
}

const curlComillas = s => "'" + String(s).replace(/'/g, "'\\''") + "'";
const curlArg = s => (/^[A-Za-z0-9_.\/:=@%+,-]+$/.test(s) ? s : curlComillas(s));
function curlGenerar(r) {
  const p = ["curl", ...r.flags];
  if (r.metodo) p.push("-X", curlArg(r.metodo));
  if (r.url) p.push(curlComillas(r.url));
  for (const h of r.headers) p.push("-H", curlComillas(h));
  if (r.cuerpo !== null) p.push(r.datoFlag, curlComillas(r.cuerpo));
  if (r.timeout) p.push("-m", curlArg(r.timeout));
  return p.join(" ");
}

// Reemplaza las variables por los valores de ejemplo del panel; los secretos se enmascaran y lo que no tiene valor queda como ${nombre}.
function curlResolver(texto) {
  return texto.replace(/\$\{(SECRETO:[^}\s]+|[a-z][a-z0-9_]{0,31})\}/g, (m, n) => {
    if (n.startsWith("SECRETO:")) return "••••";
    const v = curlValores[n];
    return typeof v === "string" && v !== "" ? v : m;
  });
}

// Nombres que el guardado acepta: los del sistema, las variables fijas de la prueba y lo que cualquier paso extrae.
function curlConocidas() {
  const conocidas = new Set([...Object.keys(CURL_DEL_SISTEMA), ...Object.keys(curlExtras.variables || {})]);
  for (const c of el("curl-pasos").querySelectorAll('[data-curl-extraccion] input[aria-label^="Guardar como"]')) conocidas.add(c.value.trim());
  return conocidas;
}

function curlActualizarVistas() {
  const conocidas = curlConocidas();
  for (const b of curlBloques()) b.vista(conocidas);
}

// El valor de «igual», «distinto» y «contiene» es JSON (200, "texto", true, null) para que editar y guardar no cambie su tipo.
function curlValorJson(texto) {
  try {
    return JSON.parse(texto);
  } catch (e) {
    return texto;
  }
}

function curlNumero(texto, que) {
  const n = Number(String(texto).trim());
  if (String(texto).trim() === "" || !Number.isFinite(n)) throw new Error(que + ": escribí un número.");
  return n;
}

function curlCriterio(tipo, nombre, valor) {
  const ruta = () => { if (!nombre.trim()) throw new Error("Falta la ruta del campo JSON (por ejemplo $.total)."); return nombre.trim(); };
  const cabecera = () => { if (!nombre.trim()) throw new Error("Falta el nombre de la cabecera."); return nombre.trim(); };
  switch (tipo) {
    case "estado_igual": return { tipo: "estado", igual: curlNumero(valor, "El estado HTTP") };
    case "estado_en": return { tipo: "estado", en: valor.split(",").map(x => curlNumero(x, "Los estados HTTP")) };
    case "estado_clase": return { tipo: "estado", clase: valor.trim() };
    case "cabecera_presente": return { tipo: "cabecera_presente", nombre: cabecera() };
    case "cabecera_igual": return { tipo: "cabecera_valor", nombre: cabecera(), igual: valor };
    case "cabecera_contiene": return { tipo: "cabecera_valor", nombre: cabecera(), contiene: valor };
    case "cuerpo_contiene": return { tipo: "cuerpo", contiene: valor };
    case "cuerpo_no_contiene": return { tipo: "cuerpo", contiene: valor, negar: true };
    case "cuerpo_regex": return { tipo: "cuerpo", regex: valor };
    case "json_igual": return { tipo: "json", ruta: ruta(), igual: curlValorJson(valor) };
    case "json_distinto": return { tipo: "json", ruta: ruta(), distinto: curlValorJson(valor) };
    case "json_contiene": return { tipo: "json", ruta: ruta(), contiene: curlValorJson(valor) };
    case "json_existe": return { tipo: "json", ruta: ruta(), existe: true };
    case "json_mayor": return { tipo: "json", ruta: ruta(), mayor: curlNumero(valor, "El valor") };
    case "json_lista_mayor": return { tipo: "json", ruta: ruta(), longitud: { mayor: curlNumero(valor, "La cantidad") } };
    default: return { tipo: "tiempo_maximo", ms: curlNumero(valor, "El tiempo máximo") };
  }
}

// Inversa de curlCriterio: null si la condición no es de las que arma la pantalla (se edita como JSON).
function curlCondicion(c) {
  const claves = Object.keys(c);
  const es = (...ks) => claves.length === ks.length && ks.every(k => k in c);
  if (c.tipo === "estado" && es("tipo", "igual")) return ["estado_igual", "", String(c.igual)];
  if (c.tipo === "estado" && es("tipo", "en") && Array.isArray(c.en)) return ["estado_en", "", c.en.join(", ")];
  if (c.tipo === "estado" && es("tipo", "clase") && typeof c.clase === "string") return ["estado_clase", "", c.clase];
  if (c.tipo === "cabecera_presente" && es("tipo", "nombre")) return ["cabecera_presente", c.nombre, ""];
  if (c.tipo === "cabecera_valor" && es("tipo", "nombre", "igual")) return ["cabecera_igual", c.nombre, c.igual];
  if (c.tipo === "cabecera_valor" && es("tipo", "nombre", "contiene")) return ["cabecera_contiene", c.nombre, c.contiene];
  if (c.tipo === "cuerpo" && es("tipo", "contiene")) return ["cuerpo_contiene", "", c.contiene];
  if (c.tipo === "cuerpo" && es("tipo", "contiene", "negar") && c.negar === true) return ["cuerpo_no_contiene", "", c.contiene];
  if (c.tipo === "cuerpo" && es("tipo", "no_contiene")) return ["cuerpo_no_contiene", "", c.no_contiene];
  if (c.tipo === "cuerpo" && es("tipo", "regex")) return ["cuerpo_regex", "", c.regex];
  if (c.tipo === "json" && es("tipo", "ruta", "igual")) return ["json_igual", c.ruta, JSON.stringify(c.igual)];
  if (c.tipo === "json" && es("tipo", "ruta", "distinto")) return ["json_distinto", c.ruta, JSON.stringify(c.distinto)];
  if (c.tipo === "json" && es("tipo", "ruta", "contiene")) return ["json_contiene", c.ruta, JSON.stringify(c.contiene)];
  if (c.tipo === "json" && es("tipo", "ruta", "existe") && c.existe === true) return ["json_existe", c.ruta, ""];
  if (c.tipo === "json" && es("tipo", "ruta", "mayor")) return ["json_mayor", c.ruta, String(c.mayor)];
  if (c.tipo === "json" && es("tipo", "ruta", "longitud") && Object.keys(c.longitud || {}).join() === "mayor") return ["json_lista_mayor", c.ruta, String(c.longitud.mayor)];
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
  campoNombre.dataset.curlInsertable = campoValor.dataset.curlInsertable = "1";
  const ajustar = () => {
    const d = CURL_CONDICIONES[select.value];
    campoNombre.hidden = !d.campos.includes("nombre");
    campoValor.hidden = !d.campos.includes("valor");
    campoNombre.placeholder = select.value.startsWith("json_") ? d.ejemplo : "Nombre de la cabecera";
    campoValor.placeholder = d.valor || (d.campos.includes("nombre") ? "Valor" : d.ejemplo);
  };
  select.onchange = ajustar;
  ajustar();
  const quitar = adminButton("Quitar", () => { fila.remove(); }, "mini danger");
  quitar.setAttribute("aria-label", "Quitar condición");
  fila.append(select, campoNombre, campoValor, quitar);
  fila.dataset.curlFila = "1";
  fila.leer = () => curlCriterio(select.value, campoNombre.value, campoValor.value);
  return fila;
}

// Valores que un paso extrae de la respuesta para los pasos siguientes (${nombre}).
function curlFilaExtraccion(e = { desde: "json", ruta: "", como: "", secreto: false }) {
  const fila = node("div", "");
  fila.className = "row";
  fila.dataset.curlExtraccion = "1";
  const desde = node("select", "");
  desde.setAttribute("aria-label", "De dónde se extrae");
  for (const [clave, texto] of Object.entries(CURL_EXTRACCIONES)) {
    const o = node("option", texto);
    o.value = clave;
    o.selected = clave === e.desde;
    desde.append(o);
  }
  const dato = node("input", "");
  dato.setAttribute("aria-label", "Ruta, patrón o nombre");
  dato.maxLength = 500;
  dato.value = e.ruta ?? e.patron ?? e.nombre ?? "";
  const como = node("input", "");
  como.setAttribute("aria-label", "Guardar como (variable)");
  como.maxLength = 32;
  como.placeholder = "variable";
  como.value = e.como || "";
  const secreto = document.createElement("input");
  secreto.type = "checkbox";
  secreto.checked = !!e.secreto;
  secreto.setAttribute("aria-label", "El valor es secreto");
  const etiqueta = node("label", " secreto");
  etiqueta.prepend(secreto);
  const ajustar = () => { dato.placeholder = { json: "$.token", regex: "token=([a-z0-9]+)", cabecera: "Location", cookie: "sesion" }[desde.value]; };
  desde.onchange = ajustar;
  ajustar();
  const quitar = adminButton("Quitar", () => fila.remove(), "mini danger");
  quitar.setAttribute("aria-label", "Quitar extracción");
  fila.append(desde, dato, como, etiqueta, quitar);
  fila.leer = () => {
    const base = { desde: desde.value, como: como.value.trim(), secreto: secreto.checked };
    const clave = { json: "ruta", regex: "patron", cabecera: "nombre", cookie: "nombre" }[desde.value];
    if (!dato.value.trim() || !base.como) throw new Error("Cada valor a extraer necesita su ruta, patrón o nombre y la variable donde se guarda.");
    return { ...base, [clave]: dato.value.trim() };
  };
  return fila;
}

const CURL_CLAVES_EXTRACCION = { json: ["ruta"], regex: ["patron"], cabecera: ["nombre"], cookie: ["nombre"] };
function curlExtraccionEditable(e) {
  const propias = CURL_CLAVES_EXTRACCION[e?.desde];
  return !!propias && Object.keys(e).every(k => ["desde", "como", "secreto", ...propias].includes(k)) && propias.every(k => typeof e[k] === "string");
}

// Un paso se edita en el formulario si todo lo que trae lo representa: si no, la prueba se edita como JSON completo.
function curlEditable(paso) {
  const c = paso.criterio;
  const combinada = c?.tipo === "todas";
  // El editor arma `todas` con solo `de`: negar, descripcion u otra clave se perderían al guardar.
  if (combinada && !(Object.keys(c).length === 2 && Array.isArray(c.de))) return false;
  const lista = !c ? [] : combinada ? c.de : [c];
  return Object.keys(paso).every(k => ["id", "curl", "criterio", "continuar_si_falla", "limpieza", "extraer"].includes(k)) &&
    ["omitir", "continuar", "abortar"].includes(paso.continuar_si_falla ?? "omitir") && (paso.extraer || []).every(curlExtraccionEditable) &&
    lista.every(x => curlCondicion(x));
}
const curlRepresentable = p => {
  try {
    return !!p && typeof p === "object" && Array.isArray(p.pasos) && p.pasos.length > 0 &&
      p.pasos.every(x => x && typeof x === "object" && typeof x.id === "string" && typeof x.curl === "string" && curlEditable(x)) &&
      Object.keys(p).every(k => CURL_PROPIAS_EDITOR.includes(k) || ["variables", "catalogo", "permitir_tls_inseguro"].includes(k));
  } catch (e) {
    return false;
  }
};

// Pruebas guardadas por versiones viejas pueden venir sin id de paso, con pasos que no son objetos o sin campos nuevos:
// se completan en una copia (nunca se escribe nada hasta que la persona guarda) para que el formulario las pueda abrir.
function curlNormalizar(prueba) {
  const base = prueba && typeof prueba === "object" && !Array.isArray(prueba) ? JSON.parse(JSON.stringify(prueba)) : {};
  if (!Array.isArray(base.pasos)) return base;
  const usados = new Set(base.pasos.filter(x => x && typeof x.id === "string").map(x => x.id));
  let n = 0;
  base.pasos = base.pasos.filter(x => x && typeof x === "object" && !Array.isArray(x)).map(x => {
    if (typeof x.id !== "string" || !x.id) {
      do { n++; } while (usados.has("paso" + n));
      x.id = "paso" + n;
      usados.add(x.id);
    }
    if (typeof x.curl !== "string") x.curl = x.curl == null ? "" : String(x.curl);
    return x;
  });
  return base;
}

const curlEtiqueta = (texto, campo) => { const l = node("label", texto); l.append(campo); return l; };

// Un bloque por paso: curl, verificación (condiciones), valores a extraer y opciones. El primero conserva los ids que usa el E2E.
function curlBloquePaso(paso, primero) {
  const caja = document.createElement("fieldset");
  caja.className = "stack";
  caja.dataset.curlPaso = "1";
  const leyenda = document.createElement("legend");
  caja.append(leyenda);
  const id = node("input", "");
  id.maxLength = 32;
  id.pattern = "[a-z][a-z0-9_]{0,31}";
  id.value = paso.id;
  id.setAttribute("aria-label", "Identificador del paso");
  const curl = node("textarea", "");
  curl.rows = 3;
  curl.maxLength = 16384;
  curl.spellcheck = false;
  curl.autocomplete = "off";
  curl.required = true;
  curl.placeholder = "curl -sS https://example.com/";
  curl.value = paso.curl;
  curl.dataset.curlInsertable = "1";
  // La petición por campos: el curl de abajo es lo que se guarda; los campos lo leen y lo reescriben (en los dos sentidos).
  const metodo = node("select", "");
  for (const [v, t] of [["", "Según el curl"], ...["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map(m => [m, m])]) {
    const o = node("option", t);
    o.value = v;
    metodo.append(o);
  }
  const url = node("input", "");
  url.maxLength = 4096;
  url.spellcheck = false;
  url.autocomplete = "off";
  url.placeholder = "https://host:puerto/ruta?clave=${repo}";
  url.dataset.curlUrl = "1";
  const headers = node("textarea", "");
  headers.rows = 3;
  headers.maxLength = 8192;
  headers.spellcheck = false;
  headers.autocomplete = "off";
  headers.placeholder = "Authorization: Bearer ${SECRETO:alias}";
  const cuerpo = node("textarea", "");
  cuerpo.rows = 2;
  cuerpo.maxLength = 16384;
  cuerpo.spellcheck = false;
  cuerpo.autocomplete = "off";
  const timeout = node("input", "");
  timeout.maxLength = 8;
  timeout.inputMode = "decimal";
  timeout.placeholder = "10";
  for (const c of [url, headers, cuerpo]) c.dataset.curlInsertable = "1";
  const campos = [metodo, url, headers, cuerpo, timeout];
  const aviso = node("p", "No se puede separar este curl en campos (comillas sin cerrar, pipes u opciones sin campo): editalo directo en «Como comando curl».");
  aviso.className = "aviso";
  aviso.hidden = true;
  const desconocidas = node("p", "");
  desconocidas.className = "aviso";
  desconocidas.hidden = true;
  const salidaVista = node("pre", "");
  salidaVista.className = "curl-vista";
  salidaVista.dataset.curlVista = "1";
  let parseado = null;
  const vista = (conocidas = curlConocidas()) => {
    const lineas = [];
    if (parseado) {
      lineas.push((metodo.value || (cuerpo.value || parseado.cuerpo === "" ? "POST" : "GET")) + " " + curlResolver(url.value.trim()), ...curlLineas(headers.value).map(curlResolver));
      if (cuerpo.value) lineas.push("", "Cuerpo:", curlResolver(cuerpo.value));
      if (timeout.value.trim()) lineas.push("", "Timeout: " + timeout.value.trim() + " s");
    } else {
      lineas.push("Se completa cuando el curl se puede separar en campos.");
    }
    salidaVista.textContent = lineas.join("\n");
    const faltan = new Set();
    for (const c of [url, headers, cuerpo, curl]) {
      const propias = [...c.value.matchAll(/\$\{([a-z][a-z0-9_]{0,31})\}/g)].map(m => m[1]).filter(n => !conocidas.has(n));
      c.classList.toggle("curl-desconocida", propias.length > 0);
      propias.forEach(n => faltan.add("${" + n + "}"));
    }
    desconocidas.hidden = !faltan.size;
    desconocidas.textContent = faltan.size ? "Variable desconocida: " + [...faltan].join(", ") + ". Usá una del panel de variables o un valor extraído en un paso anterior; si no, no se puede guardar." : "";
  };
  const desdeCurl = () => {
    parseado = curlParsear(curl.value);
    for (const c of campos) c.disabled = !parseado;
    aviso.hidden = !!parseado;
    if (parseado) {
      if (![...metodo.options].some(o => o.value === parseado.metodo)) {
        const o = node("option", parseado.metodo);
        o.value = parseado.metodo;
        metodo.append(o);
      }
      metodo.value = parseado.metodo;
      url.value = parseado.url;
      headers.value = parseado.headers.join("\n");
      cuerpo.value = parseado.cuerpo ?? "";
      timeout.value = parseado.timeout;
    }
    vista();
  };
  const desdeCampos = () => {
    if (!parseado) return;
    parseado = { ...parseado, metodo: metodo.value, url: url.value.trim(), headers: curlLineas(headers.value),
      cuerpo: cuerpo.value === "" ? (parseado.cuerpo === "" ? "" : null) : cuerpo.value, timeout: timeout.value.trim() };
    curl.value = curlGenerar(parseado);
    vista();
  };
  curl.addEventListener("input", desdeCurl);
  for (const c of campos) c.addEventListener("input", desdeCampos);
  metodo.addEventListener("change", desdeCampos);
  metodo.setAttribute("aria-label", "Método HTTP");
  const linea = document.createElement("div");
  linea.className = "curl-linea";
  linea.append(curlEtiqueta("Método", metodo), curlEtiqueta("URL completa (esquema, host o marcador, puerto, ruta y query)", url));
  const finos = document.createElement("div");
  finos.className = "curl-linea curl-fino";
  finos.append(curlEtiqueta("Cuerpo (opcional)", cuerpo), curlEtiqueta("Timeout (s)", timeout));
  const vistaCaja = document.createElement("div");
  vistaCaja.className = "stack";
  vistaCaja.append(node("strong", "Vista previa resuelta: método, URL, headers, cuerpo y timeout (con los valores de ejemplo del panel; los secretos se enmascaran)"), salidaVista, desconocidas);
  const analisis = node("div", "");
  analisis.className = "stack";
  analisis.setAttribute("role", "status");
  const analizar = adminButton("Analizar curl", async () => {
    analisis.replaceChildren();
    try {
      const r = await post("/api/curls/analizar", { texto: curl.value });
      if (r.error) {
        analisis.append(node("p", "No se puede usar este curl: " + r.error.mensaje));
        return;
      }
      if (r.secretos_a_cargar.length && r.curl_tapado) {
        curl.value = r.curl_tapado;  // el valor en claro no se queda en la pantalla
        desdeCurl();
        analisis.append(node("p", "Se reemplazaron las credenciales por marcas ${SECRETO:nombre}: " +
          r.secretos_a_cargar.map(s => s.nombre + " (" + s.origen + ")").join(", ") + "."));
      }
      for (const a of r.advertencias) analisis.append(node("p", "Aviso · " + a.opcion + ": " + a.mensaje));
      for (const p of r.pedidos) analisis.append(node("p", "Pedido: " + p.metodo + " " + p.url));
    } catch (e) {
      analisis.append(node("p", e.message));
    }
  }, "");
  const condiciones = node("div", "");
  condiciones.className = "stack";
  const c = paso.criterio;
  for (const x of !c ? [] : c.tipo === "todas" ? c.de : [c]) condiciones.append(curlFilaCondicion(...curlCondicion(x)));
  const agregar = adminButton("Agregar condición", () => condiciones.append(curlFilaCondicion()), "");
  const verificacion = document.createElement("fieldset");
  verificacion.className = "stack";
  const lv = document.createElement("legend");
  lv.textContent = "Verificación: la prueba es correcta si se cumplen todas estas condiciones";
  verificacion.append(lv, condiciones, agregar);
  const extracciones = node("div", "");
  extracciones.className = "stack";
  for (const e of paso.extraer || []) extracciones.append(curlFilaExtraccion(e));
  const agregarExtraccion = adminButton("Agregar valor a extraer", () => extracciones.append(curlFilaExtraccion()), "");
  const continuar = node("select", "");
  for (const [v, t] of [["omitir", "Omitir los pasos que dependen de este"], ["continuar", "Seguir con los demás pasos"], ["abortar", "Abortar la prueba"]]) {
    const o = node("option", t);
    o.value = v;
    o.selected = (paso.continuar_si_falla || "omitir") === v;
    continuar.append(o);
  }
  const limpieza = document.createElement("input");
  limpieza.type = "checkbox";
  limpieza.checked = !!paso.limpieza;
  const etiquetaLimpieza = node("label", " Es un paso de limpieza (corre aunque la prueba se aborte)");
  etiquetaLimpieza.prepend(limpieza);
  const quitar = adminButton("Quitar este paso", () => { caja.remove(); curlRenumerar(); }, "mini danger");
  const opciones = document.createElement("details");
  opciones.className = "stack";
  opciones.append(node("summary", "Valores a extraer y opciones del paso"), node("p", "Lo que se extrae queda disponible como ${variable} en los pasos siguientes."),
    extracciones, agregarExtraccion, curlEtiqueta("Si este paso falla", continuar), etiquetaLimpieza);
  opciones.open = !!(paso.extraer?.length || paso.limpieza || (paso.continuar_si_falla && paso.continuar_si_falla !== "omitir"));
  const fila = document.createElement("div");
  fila.className = "row";
  fila.append(curlEtiqueta("Identificador", id), quitar);
  const peticion = document.createElement("div");
  peticion.className = "stack curl-peticion";
  peticion.append(linea, curlEtiqueta("Headers (uno por línea, Nombre: valor)", headers), finos, aviso,
    curlEtiqueta("Como comando curl (método, URL, cabeceras y cuerpo)", curl), analizar, analisis, vistaCaja);
  caja.append(fila, peticion, verificacion, opciones);
  if (primero) {
    url.id = "curl-url";
    metodo.id = "curl-metodo";
    headers.id = "curl-headers";
    cuerpo.id = "curl-cuerpo";
    timeout.id = "curl-timeout";
    salidaVista.id = "curl-preview";
    curl.id = "curl-text";
    condiciones.id = "curl-conditions";
    agregar.id = "curl-add-condition";
    analizar.id = "curl-analyze";
    analisis.id = "curl-analysis";
  }
  caja.leyenda = leyenda;
  caja.quitar = quitar;
  caja.curl = curl;
  caja.vista = vista;
  desdeCurl();
  caja.leer = () => {
    const p = { id: id.value.trim(), curl: curl.value };
    const conds = [...condiciones.querySelectorAll("[data-curl-fila]")].map(f => f.leer());
    if (conds.length) p.criterio = conds.length === 1 ? conds[0] : { tipo: "todas", de: conds };
    const ext = [...extracciones.querySelectorAll("[data-curl-extraccion]")].map(f => f.leer());
    if (ext.length) p.extraer = ext;
    if (continuar.value !== "omitir") p.continuar_si_falla = continuar.value;
    if (limpieza.checked) p.limpieza = true;
    return p;
  };
  return caja;
}

function curlBloques() {
  return [...el("curl-pasos").querySelectorAll("[data-curl-paso]")];
}

function curlRenumerar() {
  const bloques = curlBloques();
  bloques.forEach((b, i) => {
    b.leyenda.textContent = bloques.length > 1 ? "Paso " + (i + 1) + " de " + bloques.length : "Comando y verificación";
    b.quitar.hidden = bloques.length < 2;
  });
}

function curlAgregarPaso(paso) {
  const n = curlBloques().length;
  let id = "paso" + (n + 1);
  const usados = new Set(curlBloques().map(b => b.querySelector("input").value.trim()));
  for (let k = n + 1; usados.has(id); k++) id = "paso" + (k + 1);
  const bloque = curlBloquePaso(paso || { id, curl: "", criterio: { tipo: "estado", igual: 200 } }, n === 0);
  el("curl-pasos").append(bloque);
  curlRenumerar();
  return bloque;
}

function curlLineas(texto) {
  return texto.split("\n").map(l => l.trim()).filter(Boolean);
}

// Carga una prueba (la que pasa curlRepresentable) en el formulario.
function curlCargarEnFormulario(prueba) {
  curlExtras = Object.fromEntries(Object.entries(prueba).filter(([k]) => !CURL_PROPIAS_EDITOR.includes(k)));
  el("curl-name").value = prueba.nombre || "";
  el("curl-desc").value = prueba.descripcion || "";
  el("curl-severity").querySelector("option[data-extra]")?.remove();
  if (prueba.severidad === "info") {
    const o = node("option", CURL_SEVERIDAD.info);
    o.value = "info";
    o.dataset.extra = "1";
    el("curl-severity").append(o);
  }
  el("curl-severity").value = prueba.severidad || "media";
  el("curl-bloqueante").checked = !!prueba.bloqueante;
  el("curl-error-cuenta").checked = !!prueba.error_cuenta_incumplimiento;
  el("curl-test-hosts").value = (prueba.hosts_permitidos || []).join("\n");
  el("curl-pasos").replaceChildren();
  for (const paso of prueba.pasos) curlAgregarPaso(paso);
}

function curlLimpiarFormulario() {
  curlModoJson(false);
  el("curl-json").value = "";
  curlEditando = null;
  curlMarcadorPendiente = null;
  curlExtras = {};
  curlUltimoCampo = null;
  el("curl-form-title").textContent = "Nueva prueba";
  el("curl-pasos").replaceChildren();
  curlCargarEnFormulario({ nombre: "", severidad: "media", hosts_permitidos: [],
    pasos: [{ id: "paso1", curl: "", criterio: { tipo: "estado", igual: 200 } }] });
  el("curl-analysis").replaceChildren();
  el("curl-form-result").textContent = "";
}

// Arma la prueba con lo que hay en el formulario. Lanza Error con un mensaje para mostrar si algo no está bien.
function curlConstruir() {
  const pasos = curlBloques().map(b => b.leer());
  if (!pasos.length) throw new Error("La prueba necesita al menos un paso.");
  pasos.forEach((p, i) => {
    if (!p.curl.trim()) throw new Error("Paso " + (i + 1) + ": falta el comando curl.");
    if (!p.criterio) throw new Error("Paso " + (i + 1) + ": agregá al menos una condición de verificación.");
  });
  let hosts = curlLineas(el("curl-test-hosts").value);
  if (!hosts.length) hosts = [...new Set(pasos.flatMap(p => [...p.curl.matchAll(/https?:\/\/([^\/\s'"?#]+)/g)].map(m => m[1].toLowerCase())))];
  const prueba = { ...curlExtras, version: 1, nombre: el("curl-name").value.trim(), severidad: el("curl-severity").value, hosts_permitidos: hosts, pasos };
  if (el("curl-desc").value.trim()) prueba.descripcion = el("curl-desc").value.trim();
  if (el("curl-bloqueante").checked) prueba.bloqueante = true;
  if (el("curl-error-cuenta").checked) prueba.error_cuenta_incumplimiento = true;
  return prueba;
}

// Textos de un paso que pueden llevar ${...}: el curl y las condiciones, salvo rutas y regex.
function curlTextos(valor, salida = []) {
  if (typeof valor === "string") salida.push(valor);
  else if (Array.isArray(valor)) valor.forEach(v => curlTextos(v, salida));
  else if (valor && typeof valor === "object") for (const [k, v] of Object.entries(valor)) if (!["regex", "ruta", "patron"].includes(k)) curlTextos(v, salida);
  return salida;
}

// G7: una variable que no es del sistema, ni fija de la prueba, ni extraída en un paso anterior es un error antes de guardar.
function curlVariableDesconocida(prueba) {
  const conocidas = new Set([...Object.keys(CURL_DEL_SISTEMA), ...Object.keys(prueba.variables || {})]);
  for (const paso of prueba.pasos || []) {
    for (const texto of [paso.curl, ...curlTextos(paso.criterio)]) {
      for (const m of String(texto).matchAll(/\$\{([a-z][a-z0-9_]{0,31})\}/g)) {
        if (!conocidas.has(m[1])) return "${" + m[1] + "}";
      }
    }
    for (const e of paso.extraer || []) conocidas.add(e.como);
  }
  return "";
}

const curlNodos = () => typeof catalogData === "undefined" || !catalogData ? [] : catalogData.nodes;
const CURL_TIPO = { institution: "Institución", product: "Producto", component: "Componente", repository: "Repositorio" };
// El nodo y sus ancestros: una prueba de un nodo vale para los repositorios que cuelgan de él.
function curlLinea(id) {
  const linea = [];
  for (let n = curlNodos().find(x => x.id === id); n && linea.length < 8; n = curlNodos().find(x => x.id === n.parent_id)) linea.push(n.id);
  return linea;
}
const curlReposDe = objeto => curlNodos().filter(n => n.kind === "repository" && curlLinea(n.id).includes(objeto));
const curlAlcance = id => { const n = curlNodos().find(x => x.id === id); return n ? CURL_TIPO[n.kind] + " · " + fullName(id) : id; };

function curlOpciones(select, nodos) {
  const actual = select.value;
  select.replaceChildren(...nodos.map(n => {
    const option = node("option", CURL_TIPO[n.kind] + " · " + fullName(n.id));
    option.value = n.id;
    option.selected = n.id === actual;
    return option;
  }));
}

async function renderCurls() {
  curlOpciones(el("curl-repo"), curlNodos());
  try {
    const ajustes = await api("/api/curls/ajustes");
    if (!curlHostsEditado) curlHostsMostrar(ajustes.hosts_permitidos);
    curlSecretos = ajustes.secretos || [];
  } catch (e) {
    el("curl-hosts-result").textContent = e.message;
  }
  curlLlenarInsertar();
  el("curl-example").disabled = !curlNodos().some(n => n.kind === "repository");
  await renderCurlPlantillas();
  await renderCurlLista();
}

// Catálogo de pruebas (omega/curls/plantillas): se importan o se abren con «Editar» en el formulario, cargadas o no.
let curlPlantillas = [];
let curlMarcadorPendiente = null; // marcador de host de la plantilla abierta en el formulario; no se puede guardar mientras siga ahí
async function renderCurlPlantillas() {
  curlOpciones(el("curl-pl-node"), curlNodos());
  try {
    curlPlantillas = (await api("/api/curls/plantillas")).plantillas;
  } catch (e) {
    el("curl-pl-result").textContent = e.message;
  }
  // La lista se pinta en renderCurlLista, cuando ya están cargadas las pruebas (si no, todas saldrían «sin cargar»).
}

el("curl-pl-node").onchange = pintarCurlLista;
// Carga las pruebas `nombres` de la plantilla elegida en el nodo elegido. Devuelve true si el servidor las aceptó.
async function curlCargarPlantilla(plantilla, nombres) {
  const host = el("curl-pl-host").value.trim().toLowerCase();
  if (!el("curl-pl-node").value) { el("curl-pl-result").textContent = "Elegí un nodo del catálogo."; return false; }
  if (!nombres.length) { el("curl-pl-result").textContent = "Elegí al menos una prueba."; return false; }
  if (!host) { el("curl-pl-result").textContent = "Falta el host del servicio."; return false; }
  try {
    const actuales = (await api("/api/curls/ajustes")).hosts_permitidos;
    const nuevo = !actuales.includes(host);
    if (nuevo && !await confirmar("El host " + host + " queda permitido para todas las pruebas curl.\n\n¿Confirmás agregarlo?", "Permitir host")) return false;
    const r = await post("/api/objetos/" + el("curl-pl-node").value + "/curls-plantilla",
      { plantilla, host, nombres, confirmar_hosts_nuevos: nuevo ? [host] : [] });
    el("curl-pl-result").textContent = "Cargadas " + r.creadas + (r.salteadas ? ", ya existían " + r.salteadas : "") + "." + (r.aviso ? " " + r.aviso : "");
    await renderCurlLista();
    if (nuevo) curlHostsMostrar((await api("/api/curls/ajustes")).hosts_permitidos);
    return true;
  } catch (e) {
    el("curl-pl-result").textContent = e.message;
    return false;
  }
}

el("curl-pl-cargar").onclick = async () => {
  const marcadas = {};
  for (const c of el("curl-list").querySelectorAll("input[data-curl-pl]")) if (c.checked) (marcadas[c.dataset.curlPlantilla] ??= []).push(c.dataset.curlPl);
  const ids = Object.keys(marcadas);
  if (!ids.length) { el("curl-pl-result").textContent = "Marcá al menos una prueba sin cargar."; return; }
  for (const id of ids) if (!await curlCargarPlantilla(id, marcadas[id])) return;
};

// «Editar» en una fila «sin cargar»: abre la prueba de la plantilla precargada (con su verificación) para guardarla
// como prueba nueva en el nodo elegido en «Se aplica a», sin pedir el host antes.
function curlEditarDePlantilla(plantilla, nombre) {
  const nodo = el("curl-pl-node").value;
  const aviso = el("curl-pl-result");
  if (!nodo) { aviso.textContent = "Elegí un nodo del catálogo."; aviso.scrollIntoView({ block: "center" }); return; }
  const base = plantilla?.pruebas.find(t => t.nombre === nombre)?.prueba;
  if (!base) { aviso.textContent = "No se encontró «" + nombre + "» en la plantilla."; aviso.scrollIntoView({ block: "center" }); return; }
  const host = el("curl-pl-host").value.trim().toLowerCase();
  if (host && !/^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$/.test(host)) {
    aviso.textContent = "El host del servicio no es válido: usá solo letras, números, puntos y guiones (y :puerto), sin https://.";
    aviso.scrollIntoView({ block: "center" });
    return;
  }
  // Reemplazo sobre los textos del objeto (no sobre el JSON serializado): ningún carácter del host altera la estructura.
  const reemplazar = v => typeof v === "string" ? v.split(plantilla.marcador).join(host)
    : Array.isArray(v) ? v.map(reemplazar)
    : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, reemplazar(x)])) : v;
  const prueba = host ? reemplazar(base) : JSON.parse(JSON.stringify(base));
  aviso.textContent = "";
  editarCurl({ id: null, objeto: nodo, revision: 0, prueba });
  curlMarcadorPendiente = host ? null : plantilla.marcador;
  el("curl-form-title").textContent = (el("curl-form-title").textContent.includes("JSON") ? "Editar prueba (JSON)" : "Editar prueba") + " · nueva en " + curlAlcance(nodo);
  el("curl-form-result").textContent = host ? "Todavía no está cargada en este nodo: al guardar se crea."
    : "Todavía no está cargada en este nodo. Reemplazá " + plantilla.marcador + " por el host real del servicio (en el curl y en los hosts permitidos de la prueba) y guardá para crearla.";
}

async function renderCurlLista() {
  const salida = el("curl-list");
  if (!curlNodos().length) {
    salida.replaceChildren(node("p", "Primero creá un repositorio en el catálogo."), action("Abrir catálogo de repositorios", () => selectSettings("catalog")));
    return;
  }
  try {
    const r = await api("/api/curls");
    curlTodas = r.pruebas;
    curlNombresCatalogo = r.variables_catalogo;
    el("curl-avisos").replaceChildren(...(r.avisos_migracion || []).map(a => {
      const p = node("p", a);
      p.className = "aviso";
      return p;
    }));
    if ((r.avisos_migracion || []).length) el("curl-avisos").prepend(node("strong", "Migración de variables manuales: revisá estas pruebas"));
    curlLlenarInsertar();
    pintarCurlLista();
  } catch (e) {
    salida.replaceChildren(node("p", e.message));
  }
}

const CATALOG_PARENTS = {institution: null, product: "institution", component: "product", repository: "component"};
function renderCatalogAdmin() {
  const parentKind = CATALOG_PARENTS[el("catalog-kind").value];
  const parents = catalogData.nodes.filter(n => n.kind === parentKind);
  el("catalog-parent-label").hidden = !parentKind;
  el("catalog-parent").required = !!parentKind;
  setOptions("catalog-parent", parents.map(n => [fullName(n.id), n.id]));
  el("catalog-save").disabled = !!parentKind && !parents.length;
  el("catalog-list").replaceChildren(...catalogData.nodes.map(n => node("p", fullName(n.id))));
}
el("catalog-kind").onchange = renderCatalogAdmin;
el("catalog-create").onsubmit = async e => {
  e.preventDefault();
  const kind = el("catalog-kind").value;
  const parent_id = CATALOG_PARENTS[kind] ? el("catalog-parent").value : null;
  const result = el("catalog-result");
  try {
    await post("/api/catalog", {kind, name: el("catalog-name").value, parent_id});
    await loadCatalog();
    el("catalog-name").value = "";
    renderCatalogAdmin();
    if (adminPermissions.includes("ajustes")) await renderCurls();
    result.textContent = "Agregado al catálogo.";
  } catch (err) { result.textContent = err.message; }
};

// Cantidad de condiciones de verificación de una prueba (las hojas de los criterios de todos sus pasos).
function curlContarCondiciones(prueba) {
  const hojas = c => !c || typeof c !== "object" ? 0 : ["todas", "alguna", "ninguna"].includes(c.tipo) ? (Array.isArray(c.de) ? c.de : []).reduce((n, x) => n + hojas(x), 0) : 1;
  return (Array.isArray(prueba.pasos) ? prueba.pasos : []).reduce((n, p) => n + hojas(p?.criterio), 0);
}

// Método y ruta del primer paso, para distinguir las pruebas a simple vista (por ejemplo «GET /api/authentication/validate»).
function curlRutaCorta(prueba) {
  let r = null;
  try { r = curlParsear(String(Array.isArray(prueba.pasos) ? prueba.pasos[0]?.curl || "" : "")); } catch (e) { r = null; }
  if (!r) return "—";
  const ruta = r.url.replace(/^https?:\/\/[^/?#]*/i, "") || "/";
  return (r.metodo || (r.cuerpo !== null ? "POST" : "GET")).toUpperCase() + " " + ruta;
}

const curlDesmarcadas = new Set(); // «plantilla/nombre» de las filas sin cargar que el usuario destildó (por defecto van tildadas)

// Una prueba con datos raros no puede tumbar la lista: esa fila muestra un aviso y deja «Editar» y «Borrar» para arreglarla.
function curlFilaCargada(p) {
  try {
    return curlFilaCargadaSegura(p);
  } catch (e) {
    const nombre = String(p?.prueba?.nombre ?? p?.id ?? "?");
    const acciones = node("div", "");
    acciones.className = "row";
    const editar = adminButton("Editar", () => editarCurl(p));
    editar.setAttribute("aria-label", "Editar " + nombre);
    const borrar = adminButton("Borrar", () => borrarCurl(p), "mini danger");
    borrar.setAttribute("aria-label", "Borrar " + nombre);
    acciones.append(editar, borrar);
    return ["", nombre, "—", "Cargada en " + curlAlcance(p?.objeto), "—", "Datos no válidos: revisala con «Editar»", "—", acciones];
  }
}

function curlFilaCargadaSegura(p) {
  const acciones = node("div", "");
  acciones.className = "row";
  const editar = adminButton("Editar", () => editarCurl(p));
  editar.setAttribute("aria-label", "Editar " + p.prueba.nombre);
  const ejecutar = adminButton("Ejecutar", () => ejecutarCurl(p));
  ejecutar.setAttribute("aria-label", "Ejecutar " + p.prueba.nombre);
  const borrar = adminButton("Borrar", () => borrarCurl(p), "mini danger");
  borrar.setAttribute("aria-label", "Borrar " + p.prueba.nombre);
  acciones.append(ejecutar, editar, borrar);
  const condiciones = curlContarCondiciones(p.prueba);
  const parametros = (CURL_SEVERIDAD[p.prueba.severidad || "media"] || String(p.prueba.severidad)) + (p.prueba.bloqueante ? " · bloqueante" : "") +
    (p.prueba.error_cuenta_incumplimiento ? " · el error cuenta" : "");
  const resultado = p.id in curlUltimo ? (curlUltimo[p.id] ? "1 (bien)" : "0 (mal)") : "—";
  return ["", p.prueba.nombre, curlRutaCorta(p.prueba), "Cargada en " + curlAlcance(p.objeto), parametros,
    condiciones ? condiciones + (condiciones === 1 ? " condición" : " condiciones") : "Sin verificación", resultado, acciones];
}

function curlFilaSinCargar(plantilla, t) {
  const clave = plantilla.id + "/" + t.nombre;
  const caja = node("input", "");
  caja.type = "checkbox"; caja.dataset.curlPl = t.nombre; caja.dataset.curlPlantilla = plantilla.id; caja.checked = !curlDesmarcadas.has(clave);
  caja.setAttribute("aria-label", "Importar " + t.nombre);
  caja.onchange = () => { if (caja.checked) curlDesmarcadas.delete(clave); else curlDesmarcadas.add(clave); };
  const editar = adminButton("Editar", () => curlEditarDePlantilla(plantilla, t.nombre));
  editar.setAttribute("aria-label", "Editar " + t.nombre);
  return [caja, t.nombre, curlRutaCorta(t.prueba), "Sin cargar", CURL_SEVERIDAD[t.severidad] || t.severidad, "—", "—", editar];
}

// Una sola lista, siempre visible y agrupada por origen. Cada prueba de plantilla es una fila propia: una por cada nodo donde
// está cargada, o una sola «sin cargar» si no está en ninguno (se crea en el nodo de «Se aplica a»). Las propias van en su grupo.
function pintarCurlLista() {
  const salida = el("curl-list");
  if (!curlNodos().length) return;
  const q = el("curl-filter").value.trim().toLocaleLowerCase("es");
  const nombresPlantilla = new Set(curlPlantillas.flatMap(p => p.pruebas.map(t => t.nombre)));
  const pasa = fila => !q || (String(fila[1]) + " " + fila[2] + " " + fila[3]).toLocaleLowerCase("es").includes(q);
  const grupos = curlPlantillas.map(plantilla => ({
    titulo: plantilla.nombre.replace(/\s*\(.*\)\s*$/, ""), detalle: plantilla.nombre, total: plantilla.pruebas.length,
    filas: plantilla.pruebas.flatMap(t => {
      const cargadas = curlTodas.filter(p => p?.prueba?.nombre === t.nombre).map(curlFilaCargada);
      if (!cargadas.length) cargadas.push(curlFilaSinCargar(plantilla, t));
      return cargadas;
    }),
  }));
  const propias = curlTodas.filter(p => p && !nombresPlantilla.has(p.prueba?.nombre)).map(curlFilaCargada);
  if (propias.length) grupos.push({ titulo: "Pruebas propias", total: propias.length, filas: propias });
  const secciones = grupos.map(g => {
    const filas = g.filas.filter(pasa);
    const sec = node("section", "");
    sec.className = "stack curl-grupo";
    const nombres = new Set(filas.map(f => f[1]));
    const titulo = node("h3", g.titulo + " (" + (q ? nombres.size + " de " + g.total : g.total) + ")");
    if (g.detalle) titulo.title = g.detalle;
    sec.append(titulo,
      filas.length ? table(["Importar", "Prueba", "Curl", "Estado", "Severidad", "Verificación", "Último resultado", "Acciones"], filas)
        : node("p", "Ninguna prueba coincide con la búsqueda."));
    return sec;
  });
  salida.replaceChildren(...(grupos.length ? secciones : [node("p", "Todavía no hay pruebas curl. Creá una con «Nueva prueba».")]));
}

function curlAbrirFormulario() {
  el("curl-form").hidden = false;
  el("curl-new").hidden = true;
  curlRefrescarSistemaForm();
  el("curl-form").scrollIntoView({ block: "start" });
  el("curl-name").focus({ preventScroll: true });
}

function curlCerrarFormulario() {
  curlLimpiarFormulario();
  el("curl-form").hidden = true;
  el("curl-new").hidden = false;
}

// El JSON completo (pasos, criterios, variables fijas) es la opción avanzada; `puedeVolver` dice si el formulario lo representa.
function curlModoJson(activo, puedeVolver = true) {
  curlJson = activo;
  el("curl-simple").hidden = activo;
  el("curl-json-label").hidden = !activo;
  el("curl-json-barra").hidden = !activo || !puedeVolver;
}

function editarCurl(original) {
  const p = { ...original, prueba: curlNormalizar(original.prueba) };
  curlLimpiarFormulario();
  curlEditando = p.id;
  if (!curlRepresentable(p.prueba)) {
    el("curl-form-title").textContent = "Editar prueba (JSON) · revisión " + p.revision;
    el("curl-repo").value = p.objeto;
    el("curl-name").value = String(p.prueba.nombre ?? "");
    el("curl-json").value = JSON.stringify(p.prueba, null, 2);
    curlModoJson(true, false);
    curlAbrirFormulario();
    return;
  }
  el("curl-form-title").textContent = "Editar prueba · revisión " + p.revision;
  el("curl-repo").value = p.objeto;
  curlCargarEnFormulario(p.prueba);
  curlAbrirFormulario();
}

async function borrarCurl(p) {
  if (!await confirmar("¿Borrar la prueba «" + p.prueba.nombre + "»? Las revisiones anteriores quedan en el historial.", "Borrar prueba", true)) return;
  try {
    await post("/api/objetos/" + p.objeto + "/curls/" + p.id + "/borrar", {});
    if (curlEditando === p.id) curlCerrarFormulario();
    await renderCurlLista();
  } catch (e) {
    el("curl-run-result").textContent = e.message;
  }
}

async function ejecutarCurl(p, repositorio) {
  const salida = el("curl-run");
  const nodo = curlNodos().find(n => n.id === p.objeto);
  if (!repositorio && nodo?.kind !== "repository") {
    // Prueba de un nodo superior: se elige contra qué repositorio corre (de ahí salen las variables del sistema).
    const repos = curlReposDe(p.objeto);
    if (!repos.length) {
      el("curl-run-result").textContent = "«" + p.prueba.nombre + "» no tiene repositorios debajo para ejecutarse.";
      return;
    }
    const select = node("select", "");
    select.setAttribute("aria-label", "Repositorio");
    for (const r of repos) { const o = node("option", fullName(r.id)); o.value = r.id; select.append(o); }
    const fila = node("div", "");
    fila.className = "row";
    fila.append(node("span", "Ejecutar «" + p.prueba.nombre + "» en"), select, adminButton("Ejecutar", () => ejecutarCurl(p, select.value), "mini primary"));
    el("curl-run-result").textContent = "";
    salida.replaceChildren(fila);
    select.focus();
    return;
  }
  el("curl-run-result").textContent = "Ejecutando «" + p.prueba.nombre + "»…";
  salida.replaceChildren();
  try {
    const r = await post("/api/objetos/" + p.objeto + "/curls/" + p.id + "/ejecutar", repositorio ? { repositorio } : {});
    curlUltimo[p.id] = r.resultado;
    el("curl-run-result").textContent = "«" + p.prueba.nombre + "»: resultado " + r.resultado + (r.resultado ? " (bien)" : " (mal)") +
      " · " + r.estado.replace("_", " ");
    pintarCurlLista();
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
    const hosts = curlLineas(el("curl-hosts").value);
    const actuales = (await api("/api/curls/ajustes")).hosts_permitidos;
    const nuevos = [...new Set(hosts.map(h => h.trim().toLowerCase()))].filter(h => !actuales.includes(h));
    if (nuevos.length && !await confirmar("Estos hosts quedan permitidos para todas las pruebas curl:\n\n" + nuevos.join("\n") + "\n\n¿Confirmás agregarlos?", "Permitir hosts")) return;
    const r = await post("/api/curls/ajustes", { hosts_permitidos: hosts, confirmar_hosts_nuevos: nuevos });
    curlHostsMostrar(r.hosts_permitidos);
    el("curl-hosts-result").textContent = "Guardado. Hosts permitidos: " + (r.hosts_permitidos.length || "ninguno");
  } catch (e) {
    el("curl-hosts-result").textContent = e.message;
  }
};


el("curl-filter").oninput = pintarCurlLista;
el("curl-new").onclick = () => { curlLimpiarFormulario(); curlAbrirFormulario(); };
el("curl-add-paso").onclick = () => curlAgregarPaso().curl.focus();
el("curl-repo").onchange = curlRefrescarSistemaForm;
el("curl-pasos").addEventListener("input", curlActualizarVistas);
// Crea la prueba de ejemplo; si example.com no está entre los hosts permitidos, lo agrega (el botón lo dice).
el("curl-example").onclick = async () => {
  const salida = el("curl-run-result");
  // La lista puede tener cientos de filas: el resultado se muestra siempre a la vista, no al pie de la pantalla.
  const avisar = texto => { salida.textContent = texto; salida.scrollIntoView({ block: "center" }); };
  try {
    // En el repositorio elegido en «Se aplica a» si lo es; si no, en el primero que todavía tenga lugar (el tope es de 50 por nodo).
    const lugar = n => curlTodas.filter(x => x?.objeto === n.id).length < CURL_MAX_POR_NODO;
    const repos = curlNodos().filter(n => n.kind === "repository");
    if (!repos.length) throw new Error("Primero creá un repositorio en el catálogo.");
    const elegido = repos.find(n => n.id === el("curl-pl-node").value);
    const repo = [elegido, ...repos].find(n => n && lugar(n));
    if (!repo) throw new Error("Todos los repositorios llegaron al tope de " + CURL_MAX_POR_NODO + " pruebas: borrá alguna antes de crear el ejemplo.");
    if (curlTodas.some(x => x?.objeto === repo.id && x.prueba?.nombre === CURL_EJEMPLO.nombre)) {
      avisar("«" + CURL_EJEMPLO.nombre + "» ya está cargada en " + curlAlcance(repo.id) + ".");
      return;
    }
    const { hosts_permitidos } = await api("/api/curls/ajustes");
    if (!hosts_permitidos.includes("example.com")) {
      if (!await confirmar("Para crear el ejemplo hay que permitir el host example.com en todas las pruebas. ¿Lo agrego?", "Permitir example.com")) return;
      const r = await post("/api/curls/ajustes", { hosts_permitidos: [...hosts_permitidos, "example.com"], confirmar_hosts_nuevos: ["example.com"] });
      curlHostsMostrar(r.hosts_permitidos);
    }
    const creada = await post("/api/objetos/" + repo.id + "/curls", { prueba: CURL_EJEMPLO });
    await renderCurlLista();
    avisar("Creada «" + CURL_EJEMPLO.nombre + "» en " + curlAlcance(repo.id) + "." + (creada.aviso ? " " + creada.aviso : ""));
  } catch (e) {
    avisar(e.message);
  }
};
el("curl-cancel").onclick = curlCerrarFormulario;
document.querySelector('#settings-sections [data-area="curls"]').addEventListener("click", () => { renderCurls(); });

// Opción avanzada: la misma prueba como JSON completo. Al volver, el formulario la lee de nuevo si la representa.
el("curl-json-abrir").onclick = () => {
  try {
    el("curl-json").value = JSON.stringify(curlConstruir(), null, 2);
  } catch (e) {
    el("curl-form-result").textContent = e.message;
    return;
  }
  el("curl-form-result").textContent = "";
  curlModoJson(true);
};
el("curl-json-cerrar").onclick = () => {
  let prueba;
  try { prueba = JSON.parse(el("curl-json").value); } catch (e) { el("curl-form-result").textContent = "El JSON no es válido: " + e.message; return; }
  if (!prueba || typeof prueba !== "object" || !curlRepresentable(prueba)) {
    el("curl-form-result").textContent = "El formulario no representa algo de este JSON (criterios anidados, extracciones con grupo, etc.): guardalo desde acá.";
    return;
  }
  el("curl-form-result").textContent = "";
  curlCargarEnFormulario(prueba);
  curlModoJson(false);
};

async function curlGuardar(nodo, prueba) {
  const base = "/api/objetos/" + nodo + "/curls";
  const guardada = await post(curlEditando ? base + "/" + curlEditando : base, { prueba });
  curlCerrarFormulario();
  // El aviso va con la lista ya repintada: quien lo ve puede editar la revisión nueva y no la anterior.
  try {
    await renderCurlLista();
  } finally {
    el("curl-run-result").textContent = "Prueba «" + (prueba.nombre || "") + "» guardada." + (guardada.aviso ? " " + guardada.aviso : "");
  }
}

el("curl-form").onsubmit = async event => {
  event.preventDefault();
  const resultado = el("curl-form-result");
  if (!el("curl-repo").value) {
    resultado.textContent = "Elegí un nodo del catálogo antes de guardar la prueba.";
    return;
  }
  let prueba;
  try {
    if (curlJson) {
      try { prueba = JSON.parse(el("curl-json").value); } catch (e) { throw new Error("El JSON no es válido: " + e.message); }
    } else {
      prueba = curlConstruir();
    }
    if (curlMarcadorPendiente && JSON.stringify(prueba).includes(curlMarcadorPendiente)) {
      throw new Error("Reemplazá " + curlMarcadorPendiente + " por el host real del servicio (en el curl y en los hosts permitidos) antes de guardar.");
    }
    const desconocida = curlVariableDesconocida(prueba);
    if (desconocida) {
      throw new Error("La variable " + desconocida + " no existe. Usá una del sistema (" + Object.keys(CURL_DEL_SISTEMA).join(", ") +
        "), un valor extraído en un paso anterior, o escribí el valor literal (IP, host y puerto van directo en el curl).");
    }
    await curlGuardar(el("curl-repo").value, prueba);
  } catch (e) {
    resultado.textContent = e.message;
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


// Panel de variables: cada nombre es un botón que inserta ${nombre} en el último campo enfocado. Se ve el valor de ejemplo del último
// escaneo (o «Se completa al evaluar»); de un secreto solo existe el alias. En un nodo superior se listan además los repositorios de abajo.
function curlBotonVariable(texto, marca, ayuda) {
  const b = adminButton(texto, () => curlInsertar(marca), "mini");
  b.title = ayuda + " · inserta " + marca;
  return b;
}

function curlTablaSistema(filas, repositorios = []) {
  const filasTabla = filas.filter(f => f.estado !== "secreto").map(f => {
    const valor = f.estado === "por_repositorio" ? "Varía según el repositorio (ver abajo)" : f.valor || "Se completa al evaluar";
    return [curlBotonVariable(f.nombre, "${" + f.nombre + "}", f.origen), valor];
  });
  const caja = node("div", "");
  caja.dataset.curlSistema = "1";
  caja.append(table(["Variable", "Valor de ejemplo"], filasTabla));
  const boveda = node("div", "");
  boveda.className = "stack";
  boveda.id = "curl-secretos";
  boveda.append(node("strong", "Secretos de la bóveda (solo el alias)"));
  if (curlSecretos.length) {
    const fila = node("div", "");
    fila.className = "row";
    for (const alias of curlSecretos) fila.append(curlBotonVariable(alias, "${SECRETO:" + alias + "}", "Secreto de la bóveda"));
    boveda.append(fila);
  } else {
    boveda.append(node("p", "No hay secretos habilitados para cURL en la bóveda."));
  }
  caja.append(boveda);
  if (repositorios.length) {
    const tarjetas = node("div", "");
    tarjetas.className = "curl-repos";
    for (const r of repositorios) {
      const t = node("div", "");
      t.className = "curl-repo-card";
      const dl = node("dl", "");
      for (const [k, v] of [["Rama", r.rama || "—"], ["Commit", r.commit ? r.commit.slice(0, 12) : "—"], ["Lenguaje", r.lenguaje || "—"], ["Fuente", r.url || "—"]]) {
        dl.append(node("dt", k), node("dd", v));
      }
      t.append(node("strong", r.nombre), dl);
      tarjetas.append(t);
    }
    const lista = node("div", "");
    lista.dataset.curlSistemaRepos = "1";
    lista.append(node("p", "Repositorios bajo este nodo y su último escaneo"),
      tarjetas);
    caja.append(lista);
  }
  return caja;
}

// Las variables del sistema en el editor de la prueba, según el nodo elegido en «Se aplica a».
let curlSistemaPedido = 0;
async function curlRefrescarSistemaForm() {
  const destino = el("curl-form-sistema"), nodoId = el("curl-repo").value, pedido = ++curlSistemaPedido;
  if (!nodoId) { curlValores = {}; destino.replaceChildren(); curlActualizarVistas(); return; }
  try {
    const r = await api("/api/objetos/" + nodoId + "/curls-sistema");
    if (pedido !== curlSistemaPedido) return;
    curlValores = Object.fromEntries((r.sistema || []).filter(f => f.estado !== "secreto" && f.estado !== "por_repositorio").map(f => [f.nombre, f.valor]));
    destino.replaceChildren(curlTablaSistema(r.sistema || [], r.repositorios || []));
  } catch (e) {
    if (pedido !== curlSistemaPedido) return;
    curlValores = {};
    destino.replaceChildren(node("p", e.message));
  }
  curlActualizarVistas();
}

async function renderVault() {
  const out = el("vault-body");
  try {
    const r = await api("/api/boveda");
    el("vault-env").textContent = r.env;
    const rows = r.secretos.map(s => {
      const actions = node("div", "");
      actions.className = "row";
      actions.append(
        adminButton("Probar", () => probarSecreto(s)),
        adminButton("Rotar", () => { el("vault-alias").value = s.alias; el("vault-kind").value = s.kind; el("vault-value").focus(); }),
        adminButton("Borrar", () => borrarSecreto(s), "mini danger"));
      return [s.alias, s.kind, s.source_match, s.last_test, localTime(s.rotated_at || s.created_at), actions];
    });
    out.replaceChildren(rows.length ? table(["Alias", "Tipo", "Uso", "Último test", "Creado o rotado", ""], rows) : node("p", "Todavía no hay secretos en este entorno."));
  } catch (e) {
    out.replaceChildren(node("p", "No se pudo consultar la bóveda: " + e.message));
  }
}

async function probarSecreto(s) {
  const body = {};
  if (s.kind === "git_token") {
    body.target = await pedir({
      titulo: "Probar token", etiqueta: "Repositorio para probar el token", ayuda: "URL https del repositorio.", boton: "Probar", tipo: "url",
      validar: v => /^https:\/\/\S+$/i.test(v) ? "" : "Ingresá una URL que empiece con https://."
    });
    if (!body.target) return;
  }
  try {
    const r = await post("/api/boveda/" + s.alias + "/probar", body);
    el("vault-result").textContent = s.alias + ": " + r.last_test;
  } catch (e) {
    el("vault-result").textContent = e.message;
  }
  await renderVault();
}

async function borrarSecreto(s) {
  const confirm = await pedir({
    titulo: "Borrar secreto", etiqueta: "Para borrar «" + s.alias + "», escribí el alias", boton: "Borrar secreto", peligro: true,
    validar: v => v === s.alias ? "" : "El texto no coincide con el alias."
  });
  if (confirm === null) return;
  try {
    await post("/api/boveda/" + s.alias + "/borrar", { confirm });
    el("vault-result").textContent = "Secreto borrado.";
  } catch (e) {
    el("vault-result").textContent = e.message;
  }
  await renderVault();
}

el("vault-form").onsubmit = async event => {
  event.preventDefault();
  const body = { alias: el("vault-alias").value.trim(), kind: el("vault-kind").value, value: el("vault-value").value };
  if (el("vault-match").value) body.source_match = el("vault-match").value;
  try {
    const r = await post("/api/boveda", body);
    el("vault-value").value = "";
    el("vault-result").textContent = "Guardado " + r.alias + " (" + r.last_test + ").";
    await renderVault();
  } catch (e) {
    el("vault-result").textContent = e.message;
  }
};
