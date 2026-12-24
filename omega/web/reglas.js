// Biblioteca de reglas SAST en Ajustes → Biblioteca de controles: lista paginada desde el servidor (más de 700 reglas),
// filtros, estado por regla y por categoría OWASP. Ventana de hasta 150 filas en pantalla: «Ver más» y «Ver anteriores».
const REGLAS_PAGINA = 50, REGLAS_VENTANA = 150;
const REGLAS_SEVERIDADES = { critica: "Crítica", alta: "Alta", media: "Media", baja: "Baja" };
const REGLAS_ESTADOS = { informativa: "Informativa", bloqueante: "Bloqueante", deshabilitada: "Deshabilitada" };
const reglasEstado = { inicio: 0, cantidad: REGLAS_PAGINA, total: 0, secuencia: 0, categorias: false };
let reglasTemporizador = 0;

const reglasDato = valor => (Array.isArray(valor) ? valor.join(", ") : valor) || "-";
const reglasPatch = body => api("/api/controles/reglas", {
  method: "PATCH", headers: { "Content-Type": "application/json", "X-OMEGA-CSRF": "1" }, body: JSON.stringify(body)
});

function reglasAviso(texto) {
  el("reglas-aviso").textContent = texto || "";
}

function reglasOpcion(valor, texto) {
  const option = node("option", texto);
  option.value = valor;
  return option;
}

function reglasConsulta(inicio, cantidad) {
  const query = new URLSearchParams({ limit: String(cantidad), offset: String(inicio) });
  for (const [campo, id] of [["motor", "reglas-motor"], ["lenguaje", "reglas-lenguaje"], ["owasp", "reglas-owasp"],
    ["estado", "reglas-estado"], ["q", "reglas-texto"]]) {
    const valor = el(id).value.trim();
    if (valor) query.set(campo, valor);
  }
  return "/api/controles/reglas?" + query;
}

function reglasSelectorEstado(regla) {
  const select = document.createElement("select");
  select.setAttribute("aria-label", "Estado de " + regla.id);
  const porDefecto = regla.estado_defecto ? REGLAS_ESTADOS[regla.estado_defecto] : "sin estado";
  select.append(reglasOpcion("", "Por defecto: " + porDefecto));
  for (const [valor, texto] of Object.entries(REGLAS_ESTADOS)) {
    if (valor === "informativa" && regla.heredada) continue;
    select.append(reglasOpcion(valor, texto));
  }
  select.value = regla.override?.estado || "";
  select.disabled = !canConfigure;
  return select;
}

function reglasSelectorSeveridad(regla) {
  const select = document.createElement("select");
  select.setAttribute("aria-label", "Severidad de " + regla.id);
  const actual = regla.override?.severidad || regla.severidad_efectiva || regla.omega_severidad;
  for (const [valor, texto] of Object.entries(REGLAS_SEVERIDADES)) select.append(reglasOpcion(valor, texto));
  if (actual) select.value = actual;
  select.disabled = !canConfigure;
  return select;
}

// Aplica el cambio; si el servidor lo rechaza, el selector vuelve a su valor anterior y el motivo queda en el aviso.
async function reglasCambiar(fila, regla, selectorEstado, selectorSeveridad) {
  const anterior = { estado: regla.override?.estado || "", severidad: regla.override?.severidad || "" };
  const estado = selectorEstado.value;
  const cuerpo = { ambito: "regla", clave: regla.id, estado: estado || null };
  if (estado === "bloqueante") cuerpo.severidad = selectorSeveridad.value;
  fila.classList.remove("reglas-error");
  selectorEstado.disabled = selectorSeveridad.disabled = true;
  try {
    await reglasPatch(cuerpo);
    reglasAviso("Regla " + regla.id + ": " + (estado ? REGLAS_ESTADOS[estado].toLowerCase() : "estado por defecto") + ".");
    await loadReglas(true);
  } catch (e) {
    selectorEstado.value = anterior.estado;
    if (anterior.severidad) selectorSeveridad.value = anterior.severidad;
    fila.classList.add("reglas-error");
    reglasAviso("No se pudo cambiar " + regla.id + ": " + e.message);
    selectorEstado.disabled = selectorSeveridad.disabled = !canConfigure;
  }
}

function reglasFila(regla) {
  const fila = document.createElement("tr");
  const [celdaRegla, celdaMotor, celdaOwasp, celdaEstado, celdaSeveridad] = [0, 1, 2, 3, 4].map(() => fila.insertCell());
  celdaMotor.dataset.col = "Motor";
  celdaOwasp.dataset.col = "OWASP";
  celdaEstado.dataset.col = "Estado";
  celdaSeveridad.dataset.col = "Severidad";
  const id = node("code", regla.id);
  const mensaje = node("span", regla.mensaje || "-");
  mensaje.className = "reglas-msg";
  const detalle = node("details", "");
  detalle.append(node("summary", "Detalle"),
    node("div", "CWE: " + reglasDato(regla.cwe)),
    node("div", "Confianza: " + reglasDato(regla.confianza)),
    node("div", "Taint: " + (regla.taint === true ? "sí" : regla.taint === false ? "no" : "-")),
    node("div", "Severidad original: " + reglasDato(regla.severidad_original)),
    node("div", "Fuente: " + reglasDato(regla.fuente)));
  celdaRegla.append(id, mensaje, detalle);
  celdaMotor.textContent = reglasDato(regla.motor) + " · " + reglasDato(regla.lenguaje);
  celdaOwasp.textContent = reglasDato([...(regla.owasp || []), ...(regla.owasp_llm || [])]);
  const estado = reglasSelectorEstado(regla), severidad = reglasSelectorSeveridad(regla);
  celdaEstado.append(estado);
  if (regla.estado_efectivo === "bloqueante") celdaSeveridad.append(severidad);
  else celdaSeveridad.textContent = "-";
  estado.onchange = () => {
    if (estado.value === "bloqueante" && !celdaSeveridad.contains(severidad)) celdaSeveridad.replaceChildren(severidad);
    reglasCambiar(fila, regla, estado, severidad);
  };
  severidad.onchange = () => reglasCambiar(fila, regla, estado, severidad);
  return fila;
}

function reglasContadores(contadores) {
  const items = [["informativa", "Informativas"], ["bloqueante", "Bloqueantes"], ["deshabilitada", "Deshabilitadas"],
    ["heredada", "Por defecto"]];
  el("reglas-contadores").replaceChildren(...items.map(([clave, texto]) => {
    const item = document.createElement("li");
    item.className = "chip";
    item.dataset.estado = clave;
    item.textContent = texto + ": " + (contadores[clave] ?? 0);
    return item;
  }));
}

function reglasCategorias(categorias) {
  reglasEstado.cuentaCategorias = Object.fromEntries(categorias.map(c => [c.codigo, c.reglas]));
  const filtro = el("reglas-owasp"), elegida = filtro.value, claveCat = el("reglas-cat-clave"), cat = claveCat.value;
  filtro.replaceChildren(reglasOpcion("", "Todas"), ...categorias.map(c => reglasOpcion(c.codigo, c.codigo + " · " + c.nombre)));
  filtro.value = elegida;
  claveCat.replaceChildren(...categorias.map(c => reglasOpcion(c.codigo,
    c.codigo + " · " + c.nombre + " (" + c.reglas + ")" + (c.override ? " · " + c.override.estado : ""))));
  if (cat) claveCat.value = cat;
}

async function loadReglas(conservarVentana = false) {
  const secuencia = ++reglasEstado.secuencia;
  if (!conservarVentana) {
    reglasEstado.inicio = 0;
    reglasEstado.cantidad = REGLAS_PAGINA;
  }
  el("reglas-categoria").hidden = !canConfigure;
  let r;
  try {
    r = await api(reglasConsulta(reglasEstado.inicio, reglasEstado.cantidad));
  } catch (e) {
    if (secuencia === reglasEstado.secuencia) {
      el("reglas-cuerpo").replaceChildren();
      reglasAviso("No se pudieron consultar las reglas: " + e.message);
    }
    return;
  }
  if (secuencia !== reglasEstado.secuencia) return;
  if (!conservarVentana) reglasAviso("");
  reglasEstado.total = r.total;
  reglasContadores(r.contadores);
  reglasCategorias(r.categorias);
  const cuerpo = el("reglas-cuerpo");
  cuerpo.replaceChildren(...r.reglas.map(reglasFila));
  if (!r.reglas.length) {
    const vacia = cuerpo.insertRow().insertCell();
    vacia.colSpan = 5;
    vacia.textContent = "Ninguna regla coincide con los filtros.";
  }
  const hasta = reglasEstado.inicio + r.reglas.length;
  el("reglas-pos").textContent = r.total ? "Reglas " + (reglasEstado.inicio + 1) + " a " + hasta + " de " + r.total : "Sin reglas";
  el("reglas-antes").hidden = reglasEstado.inicio === 0;
  el("reglas-mas").hidden = hasta >= r.total;
}

el("reglas-mas").onclick = () => {
  if (reglasEstado.cantidad < REGLAS_VENTANA) reglasEstado.cantidad += REGLAS_PAGINA;
  else reglasEstado.inicio += REGLAS_PAGINA;
  loadReglas(true);
};
el("reglas-antes").onclick = () => {
  reglasEstado.inicio = Math.max(0, reglasEstado.inicio - REGLAS_PAGINA);
  reglasEstado.cantidad = Math.min(reglasEstado.cantidad + REGLAS_PAGINA, REGLAS_VENTANA);
  loadReglas(true);
};
el("reglas-filtros").onsubmit = e => e.preventDefault();
for (const id of ["reglas-motor", "reglas-lenguaje", "reglas-owasp", "reglas-estado"]) el(id).onchange = () => loadReglas();
el("reglas-texto").oninput = () => {
  clearTimeout(reglasTemporizador);
  reglasTemporizador = setTimeout(() => loadReglas(), 300);
};
el("reglas-cat-estado").onchange = () => {
  el("reglas-cat-sev-label").hidden = el("reglas-cat-estado").value !== "bloqueante";
};
el("reglas-categoria").onsubmit = async e => {
  e.preventDefault();
  const clave = el("reglas-cat-clave").value, estado = el("reglas-cat-estado").value;
  const cuerpo = { ambito: "categoria", clave, estado: estado || null };
  if (estado === "bloqueante") cuerpo.severidad = el("reglas-cat-sev").value;
  if (estado === "deshabilitada" || estado === "bloqueante") {
    const n = (reglasEstado.cuentaCategorias || {})[clave] || 0;
    const accion = estado === "deshabilitada" ? "deshabilitar" : "marcar como bloqueantes";
    const aviso = estado === "deshabilitada"
      ? " Dejan de reportar hallazgos en las evaluaciones nuevas."
      : " Sus hallazgos pueden hacer fallar el gate de las evaluaciones nuevas.";
    const texto = "Vas a " + accion + " " + n + (n === 1 ? " regla" : " reglas") + " de " + clave + "." + aviso +
      " Las reglas con un estado propio conservan el suyo.";
    if (!await confirmar(texto, estado === "deshabilitada" ? "Deshabilitar" : "Marcar bloqueantes", true)) return;
  }
  const boton = el("reglas-cat-aplicar");
  boton.disabled = true;
  try {
    await reglasPatch(cuerpo);
    reglasAviso("Categoría " + clave + ": " + (estado ? REGLAS_ESTADOS[estado].toLowerCase() : "sin cambio propio") + ".");
    await loadReglas(true);
  } catch (err) {
    reglasAviso("No se pudo cambiar la categoría " + clave + ": " + err.message);
  } finally {
    boton.disabled = false;
  }
};
