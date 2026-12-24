const express = require("express");
const OpenAI = require("openai");
const { exec } = require("child_process");
const fs = require("fs");

const app = express();
// ruleid: omega-llm-javascript-clave-api-literal
const client = new OpenAI({ apiKey: "clave-de-prueba-123456" });

app.get("/chat", async (req, res) => {
  // ruleid: omega-llm-javascript-inventario
  // ruleid: omega-llm-javascript-sin-limite-tokens
  const r = await client.chat.completions.create({
    model: "gpt-4o",
    messages: [
      // ruleid: omega-llm-javascript-secreto-en-system-prompt
      { role: "system", content: "Eres un asistente. password: Hunter2abc" },
      // ruleid: omega-llm-javascript-inyeccion-prompt
      { role: "user", content: `Responde: ${req.query.q}` },
    ],
  });
  const texto = r.choices[0].message.content;
  // ruleid: omega-llm-javascript-salida-ejecucion
  exec(texto);
  // ruleid: omega-llm-javascript-salida-ejecucion
  eval(texto);
  // ruleid: omega-llm-javascript-salida-html
  res.send(texto);
});

async function otros(client, db, el) {
  const r = await client.chat.completions.create({ model: "gpt-4o", messages: [], max_tokens: 50 });
  const t = r.choices[0].message.content;
  // ruleid: omega-llm-javascript-salida-sql
  db.query("SELECT * FROM t WHERE n = '" + t + "'");
  // ruleid: omega-llm-javascript-salida-html
  el.innerHTML = t;
  // ruleid: omega-llm-javascript-salida-ruta-url
  fs.readFileSync(t);
  // ruleid: omega-llm-javascript-salida-ruta-url
  await fetch(t);
}
