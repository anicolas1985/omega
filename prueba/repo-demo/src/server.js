const express = require("express");
const cors = require("cors");
const axios = require("axios");
const crypto = require("crypto");
const _ = require("lodash");
const { exec } = require("child_process");

const app = express();
app.use(express.json());
app.use(cors({ origin: "*" }));

const PAGOS_URL = "http://pagos.ejemplo.invalid/api";
const TARJETA_PRUEBA = "4111111111111111";
const CBU_PRUEBA = "0000003100000000000000";
const API_PASSWORD = "Pagos-Demo-2026!";

app.post("/api/pagos", async (req, res) => {
  console.log("pago recibido", req.body);
  console.log("tarjeta", req.body.card_number);
  const datos = _.merge({}, req.body);
  const firma = crypto.createHash("md5").update(JSON.stringify(datos)).digest("hex");
  const r = await axios.get(PAGOS_URL + "/autorizar?token=" + API_PASSWORD + "&firma=" + firma);
  res.json({ estado: r.data, tarjeta: TARJETA_PRUEBA, cbu: CBU_PRUEBA });
});

app.get("/api/reportes", (req, res) => {
  exec("generar-reporte " + req.query.nombre, (err, salida) => res.send(salida));
});

// Ruta interna que no figura en openapi.yaml: Omega la marca como "sin documentar".
app.delete("/api/clientes/:id", (req, res) => {
  console.log("borrando cliente", req.params.id);
  res.sendStatus(204);
});

app.listen(3000);
