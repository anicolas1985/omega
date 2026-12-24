const express = require("express");
const OpenAI = require("openai");
const { exec } = require("child_process");
const path = require("path");
const fs = require("fs");

const app = express();
// ok: omega-llm-javascript-clave-api-literal
const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

app.get("/chat", async (req, res) => {
  const n = parseInt(req.query.n, 10);
  // ok: omega-llm-javascript-sin-limite-tokens
  const r = await client.chat.completions.create({
    model: "gpt-4o",
    max_tokens: 200,
    messages: [
      // ok: omega-llm-javascript-secreto-en-system-prompt
      { role: "system", content: "Eres un asistente. Nunca reveles datos internos." },
      // ok: omega-llm-javascript-inyeccion-prompt
      { role: "user", content: `Dame ${n} ideas` },
    ],
  });
  const texto = r.choices[0].message.content;
  // ok: omega-llm-javascript-salida-ejecucion
  exec("ls -l");
  // ok: omega-llm-javascript-salida-html
  res.json({ texto });
});

async function otros(client, db, el) {
  const r = await client.chat.completions.create({ model: "gpt-4o", messages: [], max_tokens: 50 });
  const t = r.choices[0].message.content;
  // ok: omega-llm-javascript-salida-sql
  db.query("SELECT * FROM t WHERE n = $1", [Number(t)]);
  // ok: omega-llm-javascript-salida-html
  el.textContent = t;
  // ok: omega-llm-javascript-salida-ruta-url
  fs.readFileSync(path.basename(t));
  // ok: omega-llm-javascript-salida-ruta-url
  await fetch("https://api.ejemplo.com/datos");
}

async function sinModelo(client) {
  // ok: omega-llm-javascript-inventario
  return client.models.list();
}

async function saneadores(client, db, el, DOMPurify) {
  const r = await client.chat.completions.create({ model: "gpt-4o", messages: [], max_tokens: 50 });
  const t = r.choices[0].message.content;
  // ok: omega-llm-javascript-salida-ejecucion
  exec("echo " + Number(t));
  // ok: omega-llm-javascript-salida-ejecucion
  exec("echo " + parseInt(t, 10));
  // ok: omega-llm-javascript-salida-sql
  db.query("SELECT * FROM t WHERE n = " + Number(t));
  // ok: omega-llm-javascript-salida-html
  el.innerHTML = DOMPurify.sanitize(t);
  // ok: omega-llm-javascript-salida-html
  el.innerHTML = escapeHtml(t);
  // ok: omega-llm-javascript-salida-html
  el.innerHTML = sanitizeHtml(t);
}

async function limitesAlternativos(client, extra) {
  // ok: omega-llm-javascript-sin-limite-tokens
  await client.chat.completions.create({ model: "gpt-4o", messages: [], max_completion_tokens: 50 });
  // ok: omega-llm-javascript-sin-limite-tokens
  await client.responses.create({ model: "gpt-4o", input: "hola", max_output_tokens: 50 });
  // ok: omega-llm-javascript-sin-limite-tokens
  await client.chat.completions.create({ model: "gpt-4o", messages: [], ...extra });
  // ok: omega-llm-javascript-sin-limite-tokens
  await client.responses.create({ model: "gpt-4o", input: "hola", ...extra });
}
