import { tool } from "@langchain/core/tools";
import { ChatOpenAI } from "@langchain/openai";
import { SystemMessage } from "@langchain/core/messages";
import { execSync } from "child_process";
import express from "express";

const app = express();
// ruleid: omega-llm-javascript-inventario
const llm = new ChatOpenAI({ model: "gpt-4o" });
// ruleid: omega-llm-javascript-clave-api-literal
const llm2 = new ChatOpenAI({ model: "gpt-4o", apiKey: "clave-de-prueba-123456" });
// ruleid: omega-llm-javascript-secreto-en-system-prompt
const sistema = new SystemMessage("Usa token = abcdef123456 para la API");

app.post("/p", async (req, res) => {
  // ruleid: omega-llm-javascript-inyeccion-prompt
  const r = await llm.invoke(req.body.pregunta);
  // ruleid: omega-llm-javascript-salida-ejecucion
  execSync(r.content);
});

export const ejecutar = tool(async ({ comando }) => {
  // ruleid: omega-llm-javascript-herramienta-peligrosa
  return execSync(comando).toString();
}, { name: "ejecutar", description: "Ejecuta un comando" });
