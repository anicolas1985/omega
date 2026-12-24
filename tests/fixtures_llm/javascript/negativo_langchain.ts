import { tool } from "@langchain/core/tools";
import { ChatOpenAI } from "@langchain/openai";
import { execSync } from "child_process";

// ok: omega-llm-javascript-clave-api-literal
const llm = new ChatOpenAI({ model: "gpt-4o", apiKey: process.env.OPENAI_API_KEY });

export const hora = tool(async () => {
  // ok: omega-llm-javascript-herramienta-peligrosa
  return execSync("date").toString();
}, { name: "hora", description: "Hora actual" });

export function noEsHerramienta(comando: string) {
  // ok: omega-llm-javascript-herramienta-peligrosa
  return execSync(comando).toString();
}

import * as fs from "fs";
import * as cp from "child_process";

export const constantes = tool(async (db: any) => {
  // ok: omega-llm-javascript-herramienta-peligrosa
  cp.execSync("date");
  // ok: omega-llm-javascript-herramienta-peligrosa
  cp.exec("date");
  // ok: omega-llm-javascript-herramienta-peligrosa
  cp.spawn("date");
  // ok: omega-llm-javascript-herramienta-peligrosa
  fs.readFileSync("config.json");
  // ok: omega-llm-javascript-herramienta-peligrosa
  return db.query("SELECT 1", []);
}, { name: "constantes", description: "Consultas fijas" });
